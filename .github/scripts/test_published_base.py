"""The last published release behind a commit (#1348): a tag the registry does not serve, or
serves yanked, is no base; the newest served one of the head's kind is (a prerelease tag passed
over for a stable head); an index answer that is not one is refused; and, on a small repository
of the test's own (read under a git configuration of its own: no global or system file, no
signing), the head's own tag is excepted, a tag the head does not descend from is not read, and
the script's three exits are what its header says. No network."""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))

import published_base  # noqa: E402


def index(*entries: tuple[str, bool]) -> str:
    return "".join(
        json.dumps({"name": "bsv-rs", "vers": vers, "yanked": yanked}) + "\n"
        for vers, yanked in entries
    )


SERVED = index(("0.8.9", False), ("0.9.0", False), ("0.9.1", False), ("0.9.3", False))


class Choice(unittest.TestCase):
    def test_a_tag_the_registry_does_not_serve_is_skipped(self) -> None:
        served = published_base.published(SERVED)
        # v0.9.2 was tagged and never published: the base is the newest version served behind it
        self.assertEqual(published_base.newest_published(["v0.9.2", "v0.9.1", "v0.9.0"], served), "v0.9.1")

    def test_the_newest_served_tag_is_the_base(self) -> None:
        served = published_base.published(SERVED)
        self.assertEqual(published_base.newest_published(["v0.9.3", "v0.9.2", "v0.9.1"], served), "v0.9.3")

    def test_a_yanked_version_is_no_base(self) -> None:
        served = published_base.published(index(("0.8.9", False), ("0.9.1", True), ("0.9.0", False)))
        self.assertEqual(published_base.newest_published(["v0.9.1", "v0.9.0"], served), "v0.9.0")

    def test_no_served_tag_names_no_base(self) -> None:
        served = published_base.published(SERVED)
        self.assertIsNone(published_base.newest_published(["v0.9.2", "v1.0.0"], served))

    def test_an_answer_without_the_anchor_is_refused(self) -> None:
        with self.assertRaises(published_base.UnreadableIndex):
            published_base.published(index(("0.9.1", False)))
        with self.assertRaises(published_base.UnreadableIndex):
            published_base.published("<html>not the index</html>\n")

    def test_a_line_that_is_not_json_is_refused_by_its_own_words(self) -> None:
        with self.assertRaisesRegex(published_base.UnreadableIndex, "not JSON"):
            published_base.published(SERVED + "{not json\n")

    def test_a_prerelease_tag_between_two_stable_ones_is_passed_over_for_a_stable_head(self) -> None:
        served = published_base.published(SERVED + json.dumps({"name": "bsv-rs", "vers": "0.9.2-beta.1", "yanked": False}) + "\n")
        tags = ["v0.9.2-beta.1", "v0.9.1", "v0.9.0"]
        # as `release-checks.yml`'s `semver` job reads it: a stable head's base is a stable tag
        self.assertEqual(published_base.newest_published(tags, served), "v0.9.1")
        # and a prerelease head's base a prerelease tag
        self.assertEqual(published_base.newest_published(tags, served, prerelease=True), "v0.9.2-beta.1")
        self.assertIsNone(published_base.newest_published(["v0.9.1", "v0.9.0"], served, prerelease=True))

    def test_another_crate_is_not_read(self) -> None:
        text = SERVED + json.dumps({"name": "other", "vers": "0.9.2", "yanked": False}) + "\n"
        served = published_base.published(text)
        self.assertNotIn("0.9.2", served)


# A git configuration of the test's own: no global or system file is read, nothing is signed.
GIT_ENV = {
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
}


class Repository(unittest.TestCase):
    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
            cwd=self.repo, check=True, capture_output=True, text=True,
            env={**os.environ, **GIT_ENV},
        ).stdout.strip()

    def commit(self, name: str) -> None:
        (Path(self.repo) / name).write_text(name, encoding="utf-8")
        self.git("add", name)
        self.git("commit", "-q", "-m", name)

    def manifest(self, version: str) -> None:
        (Path(self.repo) / "Cargo.toml").write_text(
            f'[package]\nname = "bsv-rs"\nversion = "{version}"\n', encoding="utf-8"
        )
        self.git("add", "Cargo.toml")
        self.git("commit", "-q", "-m", f"version {version}")

    def run_script(self, folder: str, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        cwd = os.getcwd()
        os.chdir(folder)
        try:
            with mock.patch.dict(os.environ, GIT_ENV), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = published_base.main(list(args))
        finally:
            os.chdir(cwd)
        return code, out.getvalue(), err.getvalue()

    def test_the_three_exits_are_the_headers(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            self.repo = folder
            self.git("init", "-q", "-b", "main")
            self.manifest("0.9.0")
            self.git("tag", "v0.9.0")
            self.manifest("0.9.2-beta.1")
            self.git("tag", "v0.9.2-beta.1")
            self.manifest("0.9.1")
            self.git("tag", "v0.9.1")
            self.manifest("0.9.3")
            served = Path(folder) / "served.jsonl"
            served.write_text(SERVED + json.dumps({"name": "bsv-rs", "vers": "0.9.2-beta.1", "yanked": False}) + "\n", encoding="utf-8")
            # 0: the newest served stable tag behind the stable head, the prerelease passed over
            self.assertEqual(self.run_script(folder, "--index", str(served))[:2], (0, "v0.9.1\n"))
            # 2: no served tag of the head's kind behind it
            none = Path(folder) / "none.jsonl"
            none.write_text(index(("0.8.9", False), ("0.9.0", True), ("0.9.1", True)), encoding="utf-8")
            code, out, err = self.run_script(folder, "--index", str(none))
            self.assertEqual((code, out), (2, ""))
            self.assertIn("no v* tag of the head's kind", err)
            # 1: an index answer that is not JSON
            bad = Path(folder) / "bad.jsonl"
            bad.write_text(SERVED + "{not json\n", encoding="utf-8")
            code, out, err = self.run_script(folder, "--index", str(bad))
            self.assertEqual((code, out), (1, ""))
            self.assertIn("not JSON", err)
            # 1: a head whose Cargo.toml names no version
            (Path(folder) / "Cargo.toml").write_text("[package]\nname = \"bsv-rs\"\n", encoding="utf-8")
            self.git("commit", "-q", "-am", "no version")
            self.assertEqual(self.run_script(folder, "--index", str(served))[0], 1)

    def test_the_heads_own_tag_and_a_tag_not_behind_it_are_not_read(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            self.repo = folder
            self.git("init", "-q", "-b", "main")
            self.commit("a")
            self.git("tag", "v0.9.0")
            self.commit("b")
            self.git("tag", "v0.9.1")
            self.commit("c")
            self.git("tag", "v0.9.2")
            self.git("tag", "v0.9.2-beta.1")
            self.commit("d")
            self.git("tag", "v0.9.3")
            self.git("checkout", "-q", "-b", "side", "v0.9.0")
            self.commit("e")
            self.git("tag", "v0.9.4")
            self.git("checkout", "-q", "main")
            cwd = os.getcwd()
            os.chdir(folder)
            try:
                tags = published_base.tags_behind("HEAD")
            finally:
                os.chdir(cwd)
            # the head's own v0.9.3 excepted, v0.9.4 not behind it, the prerelease before its release
            self.assertEqual(tags, ["v0.9.2", "v0.9.2-beta.1", "v0.9.1", "v0.9.0"])
            served = published_base.published(SERVED)
            self.assertEqual(published_base.newest_published(tags, served), "v0.9.1")


if __name__ == "__main__":
    unittest.main()
