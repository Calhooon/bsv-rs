"""`links_check.py`: every relative link of `README.md` and `docs/` resolves (#1341).

A broken link planted in a real document read against the real tree is red, and each rule
(a missing file, a place outside the repository, a link from the root, a reference
definition, the text a renderer reads as no link) is held on a small tree of its own. The
tree as it stands is held green, and the script is held to write nothing.
"""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import links_check as links

REPO = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).resolve().parent / "links_check.py"
PAGE = Path("docs/RATCHETS.md")
LIVE = "](../.github/workflows/ci.yml)"


def write(root, files):
    for rel, body in files.items():
        path = Path(root) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)


class TheTree(unittest.TestCase):
    """The repository's pages as they stand, and a fault planted in a real one."""

    @classmethod
    def setUpClass(cls):
        cls.text = (REPO / PAGE).read_text()

    def planted(self, text):
        return links.check_page(REPO, PAGE, text=text)

    def test_every_relative_link_of_the_tree_resolves(self):
        self.assertEqual(links.run(REPO), [])

    def test_the_command_passes_on_the_tree(self):
        out = subprocess.run([sys.executable, "-B", str(SCRIPT), "--check"],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_the_readme_and_the_documents_are_read(self):
        read = links.pages(REPO)
        self.assertIn(Path("README.md"), read)
        self.assertIn(PAGE, read)
        self.assertTrue(all(p == Path("README.md") or p.parts[0] == "docs" for p in read))

    def test_the_real_page_reads_clean_before_a_fault_is_planted(self):
        self.assertIn(LIVE, self.text)
        self.assertEqual(self.planted(self.text), [])

    def test_a_planted_broken_link_is_red(self):
        text = self.text.replace(LIVE, "](../.github/workflows/no-such-workflow.yml)", 1)
        faults = self.planted(text)
        self.assertEqual(len(faults), 1, faults)
        line = self.text[:self.text.index(LIVE)].count("\n") + 1
        self.assertTrue(faults[0].startswith(f"docs/RATCHETS.md:{line}: "), faults)
        self.assertIn("no-such-workflow.yml", faults[0])
        self.assertIn("names no file or folder", faults[0])

    def test_the_command_is_red_on_a_planted_broken_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "repo"
            (copy / ".github" / "scripts").mkdir(parents=True)
            shutil.copy(SCRIPT, copy / ".github" / "scripts" / "links_check.py")
            shutil.copy(REPO / "README.md", copy / "README.md")
            shutil.copytree(REPO / "docs", copy / "docs")
            shutil.copytree(REPO / ".github" / "workflows", copy / ".github" / "workflows")
            for top in ("CLAUDE.md", "RELEASING.md", "SECURITY.md", "CHANGELOG.md"):
                if (REPO / top).exists():
                    shutil.copy(REPO / top, copy / top)
            script = [sys.executable, "-B", str(copy / ".github" / "scripts" / "links_check.py"),
                      "--check"]
            read = subprocess.run(script, capture_output=True, text=True)
            # the copy holds the pages and some of what they name; only the planted link counts
            before = set(read.stdout.splitlines())
            page = copy / PAGE
            page.write_text(page.read_text().replace(LIVE, "](./missing-page.md)", 1))
            out = subprocess.run(script, capture_output=True, text=True)
            self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
            added = [line for line in out.stdout.splitlines() if line not in before]
            self.assertTrue(any("missing-page.md" in line for line in added), out.stdout)

    def test_the_script_writes_nothing(self):
        tracked = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"],
                                 capture_output=True, text=True).stdout
        subprocess.run([sys.executable, "-B", str(SCRIPT), "--check"], capture_output=True)
        after = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"],
                               capture_output=True, text=True).stdout
        self.assertEqual(tracked, after)


class TheRules(unittest.TestCase):
    """Each rule on a small tree of its own."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        write(self.root, {
            "README.md": "",
            "CLAUDE.md": "a guide\n",
            "docs/a.md": "a page\n",
            "docs/sub/b.md": "a page\n",
            "src/lib.rs": "",
        })

    def tearDown(self):
        self.tmp.cleanup()

    def faults(self, page, text):
        write(self.root, {page: text})
        return links.run(self.root)

    def test_a_link_that_resolves_is_green(self):
        self.assertEqual(self.faults("docs/sub/c.md", "[a](../a.md) [b](b.md) [src](../../src/)\n"
                                     "[guide](../../CLAUDE.md#rules) ![img](./b.md \"title\")\n"
                                     "[spaced](<b.md>) [escaped](%62.md)\n"), [])

    def test_a_missing_file_is_red_with_its_line(self):
        faults = self.faults("docs/c.md", "one\n\n[gone](./gone.md)\n")
        self.assertEqual(faults, ["docs/c.md:3: `./gone.md` names no file or folder"])

    def test_an_image_is_read(self):
        faults = self.faults("docs/c.md", "![logo](img/logo.png)\n")
        self.assertEqual(len(faults), 1, faults)

    def test_a_link_from_the_root_is_read_from_the_root(self):
        self.assertEqual(self.faults("docs/sub/c.md", "[lib](/src/lib.rs)\n"), [])
        faults = self.faults("docs/sub/c.md", "[lib](/lib.rs)\n")
        self.assertEqual(len(faults), 1, faults)

    def test_a_place_outside_the_repository_is_red(self):
        faults = self.faults("docs/c.md", "[up](../../outside.md)\n")
        self.assertEqual(faults, ["docs/c.md:1: `../../outside.md` names a place outside the "
                                  "repository"])

    def test_a_reference_definition_is_read(self):
        faults = self.faults("README.md", "see [the page][p]\n\n[p]: docs/gone.md\n")
        self.assertEqual(faults, ["README.md:3: `docs/gone.md` names no file or folder"])

    def test_the_readme_is_read(self):
        faults = self.faults("README.md", "[a](docs/a.md) [gone](docs/gone.md)\n")
        self.assertEqual(len(faults), 1, faults)

    def test_a_page_outside_docs_is_not_read(self):
        self.assertEqual(self.faults("src/notes.md", "[gone](gone.md)\n"), [])

    def test_a_link_with_a_scheme_or_an_anchor_alone_is_not_read(self):
        self.assertEqual(self.faults("docs/c.md", "[web](https://example.com/gone.md) "
                                     "[mail](mailto:a@b.c) [here](#section)\n"), [])

    def test_a_target_with_parentheses_is_read_whole(self):
        write(self.root, {"docs/x(1).md": ""})
        self.assertEqual(self.faults("docs/c.md", "[x](x(1).md)\n"), [])

    def test_code_and_comments_are_no_links(self):
        text = ("`[span](gone-a.md)`\n"
                "``[two ticks](gone-b.md)``\n"
                "```\n[fenced](gone-c.md)\n```\n"
                "~~~~md\n[tilde](gone-d.md)\n```\n~~~~\n"
                "<!-- [comment](gone-e.md) -->\n")
        self.assertEqual(self.faults("docs/c.md", text), [])

    def test_a_link_after_a_fence_closes_is_read(self):
        faults = self.faults("docs/c.md", "```\ncode\n```\n[gone](gone.md)\n")
        self.assertEqual(faults, ["docs/c.md:4: `gone.md` names no file or folder"])

    def test_a_lone_backtick_hides_no_link_past_its_paragraph(self):
        faults = self.faults("docs/c.md", "a ` b\n\n[gone](gone.md)\n\nc ` d\n")
        self.assertEqual(faults, ["docs/c.md:3: `gone.md` names no file or folder"])


if __name__ == "__main__":
    unittest.main()
