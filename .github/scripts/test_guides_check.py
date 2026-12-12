"""`guides_check.py`: every file and item a guide names is in the tree, and no guide states a
line count (#1329).

Each check is held red on a fault planted in a guide: a `Lines` column, a count of lines in a
cell, a missing file and a missing name on a real guide read against the real tree (and on
each page read as a guide, the glossary among them), and every
rule on a small tree of its own. The tree as it stands is held green, and the script is held
to write nothing.
"""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import guides_check as guides

REPO = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).resolve().parent / "guides_check.py"
PRIMITIVES = Path("src/primitives/CLAUDE.md")
ROW = "| `mod.rs` | Module declarations and re-exports |"
HEADER = "| File | Purpose |\n|------|---------|\n"


def write(root, files):
    for rel, body in files.items():
        path = Path(root) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)


class TheTree(unittest.TestCase):
    """The repository's guides as they stand, and faults planted in a real one."""

    @classmethod
    def setUpClass(cls):
        cls.tree = guides.Tree(REPO)
        cls.text = (REPO / PRIMITIVES).read_text()

    def planted(self, text):
        return guides.check_guide(self.tree, PRIMITIVES, set(), guides.ELSEWHERE, text=text)

    def test_the_tree_holds_every_fact_its_guides_name(self):
        self.assertEqual(guides.run(REPO), [])

    def test_the_command_passes_on_the_tree(self):
        out = subprocess.run([sys.executable, "-B", str(SCRIPT), "--check"],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_the_real_guide_reads_clean_before_a_fault_is_planted(self):
        self.assertEqual(self.planted(self.text), [])

    def test_a_planted_lines_column_is_red(self):
        self.assertIn(HEADER + ROW, self.text)
        text = self.text.replace(HEADER + ROW, "| File | Purpose | Lines |\n|---|---|---|\n"
                                 + ROW + " 77 |", 1)
        faults = self.planted(text)
        self.assertEqual(len(faults), 1, faults)
        self.assertIn("a `Lines` column: a guide names files and items, never their size",
                      faults[0][1])

    def test_a_planted_count_of_lines_in_a_cell_is_red(self):
        text = self.text.replace(ROW, ROW[:-2] + " (77 lines) |", 1)
        faults = self.planted(text)
        self.assertEqual([m for _, m in faults], [
            "`77 lines` beside a file: a guide names files and items, never their size; "
            "drop the count"])

    def test_a_planted_missing_file_name_is_red(self):
        text = self.text.replace(ROW, "| `mod.rs` | Module declarations; see `no_such_file.rs` |", 1)
        faults = self.planted(text)
        self.assertEqual([m for _, m in faults],
                         ["`no_such_file.rs`: no such file or folder in the tree"])

    def test_a_planted_missing_item_is_red(self):
        # Built here, and this file's words are no part of the tree's in any case.
        name = "".join(["Seeded", "State", "Never", "Declared"])
        text = self.text + f"\nThe hasher is `{name}`.\n"
        faults = self.planted(text)
        self.assertEqual([m for _, m in faults],
                         [f"`{name}`: no item named `{name}` in the code"])

    def test_a_fault_planted_in_the_divergence_list_is_red(self):
        page = Path(guides.DIVERGENCES)
        self.assertIn(page, self.tree.guides())
        name = "".join(["Planted", "Row", "Never", "Declared"])
        text = (REPO / page).read_text() + f"- A row of `no_such_file.rs` and `{name}`. Ours: x.\n"
        faults = guides.check_guide(self.tree, page, set(), guides.ELSEWHERE, text=text)
        self.assertEqual([m for _, m in faults],
                         ["`no_such_file.rs`: no such file or folder in the tree",
                          f"`{name}`: no item named `{name}` in the code"])

    def test_a_fault_planted_in_the_layout_or_the_contracts_is_red(self):
        name = "".join(["Planted", "Layout", "Never", "Declared"])
        for page in (Path(guides.LAYOUT), Path(guides.CONTRACTS)):
            with self.subTest(page=page):
                self.assertIn(page, self.tree.guides())
                text = (REPO / page).read_text() + f"\nSee `no_such_file.rs` and `{name}`.\n"
                faults = guides.check_guide(self.tree, page, set(), guides.ELSEWHERE, text=text)
                self.assertEqual([m for _, m in faults],
                                 ["`no_such_file.rs`: no such file or folder in the tree",
                                  f"`{name}`: no item named `{name}` in the code"])


    def test_a_fault_planted_in_the_glossary_is_red(self):
        """The glossary (#1330) defines the guides' terms by naming files and items: read as one."""
        page = Path(guides.GLOSSARY)
        self.assertEqual(page.as_posix(), "docs/GLOSSARY.md")
        self.assertIn(page, self.tree.guides())
        self.assertEqual(guides.check_guide(self.tree, page, set(), guides.ELSEWHERE), [])
        name = "".join(["Planted", "Term", "Never", "Declared"])
        text = (REPO / page).read_text() + f"\n**Term.** See `no_such_file.rs` and `{name}`.\n"
        faults = guides.check_guide(self.tree, page, set(), guides.ELSEWHERE, text=text)
        self.assertEqual([m for _, m in faults],
                         ["`no_such_file.rs`: no such file or folder in the tree",
                          f"`{name}`: no item named `{name}` in the code"])


class ASmallTree(unittest.TestCase):
    """Each rule on a tree of its own, so a fault is the one planted."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.root = Path(self.dir)
        write(self.root, {
            "src/lib.rs": "pub mod m;\npub fn read_u16_le() {}\npub fn write_u16_le() {}\n",
            "src/m/mod.rs": "pub struct Thing;\nimpl Thing { pub fn verify_valid(&self) {} }\n",
            "src/m/a.rs": "fn a() {}\n" * 3,
            "src/m/sub/b.rs": "fn b() {}\n" * 5,
            "src/m/sub/c.rs": "fn c() {}\n" * 7,
            "tests/vectors/v.json": '{"case_name": 1}\n',
        })

    def tearDown(self):
        shutil.rmtree(self.dir)

    def check(self, guide, elsewhere=None):
        write(self.root, {"src/m/CLAUDE.md": guide})
        return guides.run(self.root, elsewhere=elsewhere or {})

    def test_true_paths_and_names_are_green(self):
        guide = (
            "| File | Purpose |\n|---|---|\n"
            "| `mod.rs` | `Thing`, `Thing::verify_valid()` |\n"
            "| `a.rs`, `sub/b.rs` | two |\n"
            "| `sub/` | a folder |\n"
            "\n| Rule | Words |\n|---|---|\n| fewer than 2048 lines | a format's rule, no file named |\n"
            "\nSee `../lib.rs`, `tests/vectors/v.json:1-2`, `src/m/sub/`, `case_name`, `u16_le`.\n"
            "A module stays under 800 lines (prose, no table).\n"
            "The reference's `readVarIntNum` in `Spend.ts:12`, BRC `wallet/0100.md:274`, `_with_budget`.\n"
            "```\n`not_a_name_in_a_fence`\n| File | Lines |\n```\n")
        self.assertEqual(self.check(guide), [])

    def test_a_lines_column_is_red_wherever_it_stands(self):
        for header in ("| File | Lines | Purpose |", "| File | Purpose | Lines |",
                       "| File | **Lines** | Purpose |", "| file | lines | purpose |",
                       "| File | Lines (wc -l) | Purpose |"):
            with self.subTest(header=header):
                faults = self.check(header + "\n|---|---|---|\n| `a.rs` | 3 | one |\n")
                self.assertEqual(len(faults), 1, faults)
                self.assertIn("a `Lines` column: a guide names files and items, never their size",
                              faults[0])

    def test_a_count_of_lines_beside_a_file_is_red(self):
        for cell, count in (("one (357 lines)", "357 lines"), ("about ~600 lines", "~600 lines"),
                            ("1,348 lines in all", "1,348 lines"), ("(<500 lines each)", "<500 lines")):
            with self.subTest(cell=cell):
                faults = self.check(f"| File | Purpose |\n|---|---|\n| `a.rs` | {cell} |\n")
                self.assertEqual(faults, [f"src/m/CLAUDE.md:3: `{count}` beside a file: a guide "
                                          "names files and items, never their size; drop the count"])

    def test_a_section_heading_names_the_folder_of_its_table(self):
        guide = "### sub/ (the nested files)\n\n| File | Purpose |\n|---|---|\n| `b.rs` | x |\n"
        self.assertEqual(self.check(guide), [])
        faults = self.check(guide.replace("`b.rs`", "`gone.rs`"))
        self.assertEqual(len(faults), 1, faults)

    def test_a_missing_file_or_folder_is_red(self):
        for span in ("gone.rs", "sub/gone.rs", "gone/", "tests/vectors/gone.json:3"):
            with self.subTest(span=span):
                faults = self.check(f"See `{span}`.\n")
                self.assertEqual(faults, [f"src/m/CLAUDE.md:1: `{span}`: no such file or folder in the tree"])

    def test_a_missing_item_is_red(self):
        for span, word in (("Gone", "Gone"), ("Thing::gone_method", "gone_method"),
                           ("gone_fn()", "gone_fn"), ("gone!", "gone"), ("GONE_CONST", "GONE_CONST")):
            with self.subTest(span=span):
                faults = self.check(f"See `{span}`.\n")
                self.assertEqual(faults, [f"src/m/CLAUDE.md:1: `{span}`: no item named `{word}` in the code"])

    def test_the_divergence_list_is_read_and_another_page_is_not(self):
        write(self.root, {"docs/DIVERGENCES.md": "- See `gone.rs`. Ours: x.\n",
                          "docs/OTHER.md": "See `gone.rs`.\n"})
        self.assertEqual(self.check("See `mod.rs`.\n"),
                         ["docs/DIVERGENCES.md:1: `gone.rs`: no such file or folder in the tree"])

    def test_the_layout_and_the_contracts_are_read(self):
        write(self.root, {"docs/LAYOUT.md": "| `gone.rs` | x |\n",
                          "docs/CONTRACTS.md": "- See `lost.rs`.\n"})
        self.assertEqual(sorted(self.check("See `mod.rs`.\n")),
                         ["docs/CONTRACTS.md:1: `lost.rs`: no such file or folder in the tree",
                          "docs/LAYOUT.md:1: `gone.rs`: no such file or folder in the tree"])

    def test_the_glossary_is_read(self):
        write(self.root, {"docs/GLOSSARY.md": "**Term.** See `gone.rs` and `GoneItem`.\n"})
        self.assertEqual(self.check("See `mod.rs`.\n"),
                         ["docs/GLOSSARY.md:1: `gone.rs`: no such file or folder in the tree",
                          "docs/GLOSSARY.md:1: `GoneItem`: no item named `GoneItem` in the code"])

    def test_a_workflow_path_is_read_and_another_dotted_path_is_not(self):
        """A workflow a page names is a file under `.github/workflows/` (#1330)."""
        write(self.root, {".github/workflows/ci.yml": "on: push\n"})
        self.assertEqual(self.check("Runs in `.github/workflows/ci.yml`, never in "
                                    "`.github/workflows/gone.yml`; see `.cargo/gone.toml`.\n"),
                         ["src/m/CLAUDE.md:1: `.github/workflows/gone.yml`: "
                          "no such file or folder in the tree"])

    def test_a_script_tests_row_is_read_and_a_file_beside_its_folder_is_not(self):
        """The script tests' rows (#1330) were paragraphs of the tests' guide: read as one."""
        write(self.root, {"tests/script_rows/test_a.md": "`tests/test_a.py` names `gone.rs`.\n",
                          "tests/script_rows/sub/test_b.md": "`lost.rs`\n",
                          "tests/script_rows/notes.txt": "`lost.rs`\n",
                          "tests/test_a.py": "x = 1\n"})
        self.assertEqual(self.check("See `mod.rs`.\n"),
                         ["tests/script_rows/test_a.md:1: `gone.rs`: no such file or folder in the tree"])

    def test_the_checks_own_tests_supply_no_word(self):
        write(self.root, {".github/scripts/test_guides_check.py": "PlantedOnly = 1\n",
                          ".github/scripts/other.py": "SeenElsewhere = 1\n"})
        self.assertEqual(self.check("See `SeenElsewhere`.\n"), [])
        self.assertEqual(self.check("See `PlantedOnly`.\n"),
                         ["src/m/CLAUDE.md:1: `PlantedOnly`: no item named `PlantedOnly` in the code"])

    def test_a_listed_span_is_read_as_elsewhere_and_an_unused_entry_is_red(self):
        self.assertEqual(self.check("Go's `NewThing`.\n", elsewhere={"NewThing": "go-sdk's"}), [])
        faults = self.check("Nothing named.\n", elsewhere={"NewThing": "go-sdk's"})
        self.assertEqual(faults, ["guides_check.py: ELSEWHERE lists `NewThing`, which no guide names: remove it"])

    def plant_a_nested_checkout(self):
        write(self.root, {"ts-stack/CLAUDE.md": "See `nowhere/missing.rs` and `NoSuchItem`.\n",
                          "ts-stack/docs/CLAUDE.md": "| File | Lines |\n|---|---|\n| `x.rs` | 4 |\n",
                          "ts-stack/lib.py": "OnlyInTheNestedCheckout = 1\n"})

    def assert_the_nested_checkout_is_not_read(self):
        files = {f.as_posix() for f in guides.walk(self.root)}
        self.assertEqual({f for f in files if f.startswith("ts-stack")}, set())
        self.assertIn("src/m/mod.rs", files)
        self.assertEqual(self.check("See `mod.rs`.\n"), [])
        self.assertEqual(self.check("See `OnlyInTheNestedCheckout`.\n"),
                         ["src/m/CLAUDE.md:1: `OnlyInTheNestedCheckout`: no item named "
                          "`OnlyInTheNestedCheckout` in the code"])

    def test_a_nested_checkout_is_no_part_of_the_walked_tree(self):
        self.plant_a_nested_checkout()
        (self.root / "ts-stack/.git").mkdir()
        self.assert_the_nested_checkout_is_not_read()

    def test_a_nested_checkout_is_no_part_of_the_listed_tree(self):
        self.plant_a_nested_checkout()
        for where in (self.root, self.root / "ts-stack"):
            env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE")}
            subprocess.run(["git", "-c", "init.defaultBranch=main", "init", "-q", str(where)],
                           check=True, capture_output=True, env=env)
        self.assert_the_nested_checkout_is_not_read()

    def test_a_hosts_own_ignore_file_is_not_read(self):
        self.plant_a_nested_checkout()
        for where in (self.root, self.root / "ts-stack"):
            env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE")}
            subprocess.run(["git", "-c", "init.defaultBranch=main", "init", "-q", str(where)],
                           check=True, capture_output=True, env=env)
        host = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, host)
        (host / "ignore").write_text("src/\n")
        (host / "gitconfig").write_text("[core]\n\texcludesFile = "
                                        + (host / "ignore").as_posix() + "\n")
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(host / "gitconfig")}):
            self.assert_the_nested_checkout_is_not_read()

    def test_the_script_writes_nothing(self):
        guide = "| File | Lines |\n|---|---|\n| `a.rs` | 4 |\n"
        write(self.root, {"src/m/CLAUDE.md": guide})
        for flags in ([], ["--check"]):
            with self.subTest(flags=flags):
                out = subprocess.run([sys.executable, "-B", str(SCRIPT), "--root", str(self.root)]
                                     + flags, capture_output=True, text=True)
                self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
                self.assertEqual((self.root / "src/m/CLAUDE.md").read_text(), guide)


if __name__ == "__main__":
    unittest.main()
