#!/usr/bin/env python3
"""Tests of public_text.py, the public text a change adds (#1187).

Each rule is planted in a change of a scratch repository made here (a base commit, then the
change) and refused, naming its place; the same text standing on the base, or in the place a
rule leaves open, is not. The dependents' names are read from the scratch repository's own
two files, and from this tree's, never from a list in a test. The step of `ci.yml` that runs the
script is held by its lines that choose the base and the range of each event.
"""

import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import public_text as pt  # noqa: E402

TREE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

LOCK = """\
schema = 1

[[consumer]]
id = "alpha-wallet"
repository = "someone/alpha-wallet-repo"
"""

DEPENDENTS = """\
# dependents

| Crate on crates.io | Newest stable |
|---|---|
| beta-engine | 0.1.0 |

| Consumer and remote manifest | Ref read |
|---|---|
| [gamma-worker](https://github.com/someone/gamma-worker-repo/blob/abc/Cargo.toml), alias `x` | `main` |

| App and remote revision | Pins |
|---|---|
| `~/bsv/delta` (private) | 0.8 |

| Proposed date | Who |
|---|---|
| 2026-10-24 | a-plain-row |
"""

CARGO = '[package]\nname = "the-crate"\nversion = "0.1.0"\n'
# an issue's number, written so that no line of this file is a closing keyword before one
def issue(n):
    return "#" + str(n)


TRAILER = "Co-Authored-By: Someone <t@example.invalid>"
MESSAGE = f"docs: a change\n\nWhat changed and why.\n\n{TRAILER}"


class Scratch:
    """A scratch repository: a base commit holding the two files of names, then a change."""

    def __init__(self, folder):
        self.root = folder
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "t@example.invalid")
        self.git("config", "user.name", "t")
        self.git("config", "commit.gpgsign", "false")
        self.write("docs/dependents.lock", LOCK)
        self.write("docs/DEPENDENTS.md", DEPENDENTS)
        self.write("Cargo.toml", CARGO)
        self.write("README.md", "on the base: a long dash \u2014 and alpha-wallet\n")
        self.commit("base\n\n" + TRAILER)
        self.base = self.git("rev-parse", "HEAD").strip()

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root, capture_output=True, text=True,
                              check=True).stdout

    def write(self, path, text):
        full = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as handle:
            handle.write(text)

    def append(self, path, text):
        with open(os.path.join(self.root, path), "a", encoding="utf-8") as handle:
            handle.write(text)

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)

    def check(self, body=None, bot=False):
        return [line for _, line in pt.check(self.root, self.base, f"{self.base}..HEAD", body, bot)]


class PublicText(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.repo = Scratch(self.folder.name)

    def tearDown(self):
        self.folder.cleanup()

    def assert_refused(self, found, *parts):
        self.assertTrue(any(all(part in line for part in parts) for line in found),
                        f"no refusal holding {parts}: {found}")

    def test_the_names_are_read_from_the_two_files(self):
        self.assertEqual(pt.dependent_names(self.repo.root),
                         {"alpha-wallet", "alpha-wallet-repo", "beta-engine", "gamma-worker",
                          "gamma-worker-repo", "delta"})

    def test_the_names_of_this_tree_hold_every_consumer_of_its_lock(self):
        names = pt.dependent_names(TREE)
        with open(os.path.join(TREE, pt.DEPENDENTS_LOCK), encoding="utf-8") as handle:
            ids = set(re.findall(r'^id = "([^"]+)"', handle.read(), re.MULTILINE))
        self.assertTrue(ids, "the lock names consumers")
        self.assertLessEqual(ids, names)
        self.assertNotIn(pt.own_name(TREE), names)

    def test_an_unchanged_tree_is_refused_nothing(self):
        self.assertEqual(self.repo.check(), [])

    def test_a_long_dash_and_an_en_dash_added_are_refused(self):
        self.repo.append("README.md", "one \u2014 two\nthree \u2013 four\n")
        self.repo.commit(MESSAGE)
        found = self.repo.check()
        self.assert_refused(found, "README.md:2: dash: U+2014")
        self.assert_refused(found, "README.md:3: dash: U+2013")
        self.assertEqual(len(found), 2, found)

    def test_a_dash_in_a_code_span_is_refused(self):
        self.repo.append("README.md", "quoted: `a \u2014 b`\n")
        self.assert_refused(self.repo.check(), "README.md:2: dash")

    def test_a_dash_in_a_new_untracked_file_is_refused(self):
        self.repo.write("docs/new.md", "fine\nnot \u2014 fine\n")
        self.assert_refused(self.repo.check(), "docs/new.md:2: dash")

    def test_a_closing_keyword_before_a_number_is_refused_in_each_form(self):
        lines = ["Fixes " + issue(12), "this does not close " + issue(3),
                 "resolved: other/repo" + issue(9),
                 "Closes " + "https://github.com/o/r/pull/7", "and it FIXED  " + issue(1)]
        self.repo.write("docs/notes.md", "".join(line + "\n" for line in lines))
        found = self.repo.check()
        for number in range(1, len(lines) + 1):
            self.assert_refused(found, f"docs/notes.md:{number}: closing-keyword")

    def test_a_closing_keyword_in_a_code_span_or_a_scoped_subject_is_not_refused(self):
        self.repo.write("docs/notes.md", "write `fixes #12` and it closes the issue\n"
                                         "fix(wallet): the deriver (#92)\n"
                                         "a prefix #12, a suffix fix\n")
        self.assertEqual(self.repo.check(), [])

    def test_a_dependent_named_outside_its_two_files_is_refused(self):
        self.repo.append("README.md", "see Beta-Engine and the delta tree\n")
        self.repo.write("docs/other.md", "a row for gamma-worker\n")
        self.repo.append("docs/DEPENDENTS.md", "beta-engine again\n")
        self.repo.append("docs/dependents.lock", "# gamma-worker\n")
        found = self.repo.check()
        self.assert_refused(found, "README.md:2: dependent: Beta-Engine")
        self.assert_refused(found, "docs/other.md:1: dependent: gamma-worker")
        self.assertEqual(len(found), 2, found)

    def test_a_longer_word_holding_a_name_is_not_a_name(self):
        self.repo.append("README.md", "the beta-engines, a delta_x, the-crate, beta-engine-2\n")
        self.assertEqual(self.repo.check(), [])

    def test_a_crate_name_with_underscores_is_refused(self):
        self.repo.append("README.md", "use gamma_worker::x;\nalpha_wallet_repo and Beta_Engine\n")
        found = self.repo.check()
        self.assert_refused(found, "README.md:2: dependent: gamma_worker")
        self.assert_refused(found, "README.md:3: dependent: alpha_wallet_repo")
        self.assertEqual(len(found), 2, found)

    def test_a_longer_word_holding_an_underscored_name_is_not_a_name(self):
        self.repo.append("README.md", "gamma_worker_x, x_beta_engine, gamma__worker\n")
        self.assertEqual(self.repo.check(), [])

    def test_a_dash_in_a_recorded_vector_is_read_by_no_dash_rule(self):
        self.repo.write("tests/vectors/x.json", '{"error": "expected 1\u201350 bytes"}\n')
        self.repo.write("tests/transaction/vectors/x.rs", "// \u2013 a recorded row\n")
        self.repo.write("tests/vector_reader.rs", "// expected 1\u201350 bytes\n")
        found = self.repo.check()
        self.assertEqual(found, ["tests/vector_reader.rs:1: dash: U+2013"])

    def test_a_dash_in_a_text_seed_of_the_corpus_is_read_by_no_dash_rule(self):
        # a seed git diffs as text (no NUL), committed under the attribute the tree gives the
        # corpus, so the dash stands on an added line the gate reads; the same bytes in a
        # target's source are refused
        seed = '{"note": "1\u201350 bytes"}\n'
        self.repo.write(".gitattributes", "fuzz/corpus/** -text\n")
        self.repo.write("fuzz/corpus/fuzz_auth_messages/certificate-9-json", seed)
        self.repo.write("fuzz/fuzz_targets/fuzz_auth_messages.rs", "// " + seed)
        self.repo.commit("seed\n\n" + TRAILER)
        numstat = self.repo.git("diff", "--numstat", self.repo.base, "--",
                                "fuzz/corpus/fuzz_auth_messages/certificate-9-json")
        self.assertTrue(numstat.startswith("1\t0\t"), numstat)
        found = self.repo.check()
        self.assertEqual(found, ["fuzz/fuzz_targets/fuzz_auth_messages.rs:1: dash: U+2013"])

    def test_a_dash_in_a_recorders_tail_is_read_by_no_dash_rule(self):
        self.repo.write("tests/wire_rows.rs", "// a row \u2014 written here\nfn f() {}\n"
                        "// BEGIN RECORDED #487\nconst RECORDING: &str = r#\"1\u201350 bytes\"#;\n")
        self.repo.write("src/wire.rs", "// BEGIN RECORDED #487\nconst R: &str = \"1\u201350\";\n")
        self.repo.write("tests/other.rs", "// BEGIN RECORDED #487 and more\n// \u2013\n")
        found = self.repo.check()
        self.assertEqual(found, ["src/wire.rs:2: dash: U+2013", "tests/other.rs:2: dash: U+2013",
                                 "tests/wire_rows.rs:1: dash: U+2014"])

    def test_a_recorded_vector_is_read_by_the_other_rules(self):
        self.repo.write("tests/vectors/x.json", '{"note": "fixes ' + issue(5) + ' for gamma-worker"}\n')
        found = self.repo.check()
        self.assert_refused(found, "tests/vectors/x.json:1: closing-keyword")
        self.assert_refused(found, "tests/vectors/x.json:1: dependent: gamma-worker")

    def test_each_recorded_folder_is_a_folder_of_this_tree_with_its_reason(self):
        for folder, reason in pt.RECORDED:
            self.assertTrue(folder.endswith("/") and os.path.isdir(os.path.join(TREE, folder)), folder)
            self.assertTrue(reason, folder)
        self.assertFalse(pt.recorded("tests/vectors_reader.rs"))
        self.assertFalse(pt.recorded("tests/support/fixtures/wire.rs"))

    def test_a_commit_message_is_read_by_no_trailer_rule(self):
        self.repo.commit("docs: a last line of any kind\n\nSigned-off-by: a bot <b@example.invalid>")
        self.assertEqual(self.repo.check(), [])

    def test_a_commit_message_is_read_by_the_text_rules(self):
        self.repo.commit("docs: closes " + issue(4) + " \u2014 for alpha-wallet\n\n" + TRAILER)
        found = self.repo.check()
        for rule in ("dash", "closing-keyword", "dependent"):
            self.assert_refused(found, "message line 1", rule)
        self.assertEqual(len(found), 3, found)

    def test_a_bots_message_is_read_for_a_closing_keyword_alone(self):
        self.repo.commit("build(deps): bump \u2014 for alpha-wallet\n\nSigned-off-by: a bot")
        self.assertEqual(self.repo.check(bot=True), [])
        self.repo.commit("build(deps): bump\n\nThis closes " + issue(6) + ".")
        self.assertEqual([line.split(": ", 1)[1] for line in self.repo.check(bot=True)],
                         ["closing-keyword: closes " + issue(6)])

    def test_a_merge_commit_is_not_read(self):
        self.repo.git("checkout", "-q", "-b", "side")
        self.repo.commit(MESSAGE)
        self.repo.git("checkout", "-q", "main")
        self.repo.commit(MESSAGE)
        self.repo.git("merge", "-q", "--no-ff", "-m", "Merge side", "side")
        self.assertEqual(self.repo.check(), [])

    def test_the_body_is_read_by_the_text_rules(self):
        body = os.path.join(self.folder.name, "..", os.path.basename(self.folder.name) + "-body.md")
        with open(body, "w", encoding="utf-8") as handle:
            handle.write("## What changes\n\nIt resolves " + issue(8) + " for gamma-worker-repo \u2013 now.\n")
        try:
            found = self.repo.check(body=body)
        finally:
            os.remove(body)
        for rule in ("dash", "closing-keyword", "dependent"):
            self.assert_refused(found, "body.md:3", rule)

    def write_body(self, text):
        body = self.folder.name + "-body.md"
        with open(body, "w", encoding="utf-8") as handle:
            handle.write(text)
        self.addCleanup(os.remove, body)
        return body

    def test_a_bots_body_with_a_dash_passes(self):
        body = self.write_body("Bumps the actions group \u2013 four updates for gamma-worker.\n")
        self.assertEqual(self.repo.check(body=body, bot=True), [])
        self.assertEqual(len(self.repo.check(body=body)), 2)

    def test_a_bots_body_with_a_closing_keyword_is_refused(self):
        body = self.write_body("Bumps the actions group \u2013 four updates.\nFixes " + issue(7) + "\n")
        found = self.repo.check(body=body, bot=True)
        self.assertEqual(len(found), 1, found)
        self.assert_refused(found, "body.md:2: closing-keyword: Fixes " + issue(7))

    def test_main_reads_bot_from_its_flag(self):
        body = self.write_body("a \u2014 b\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(pt.main(["check", "--base", self.repo.base, "--root", self.repo.root,
                                      "--body", body, "--bot"]), 0)
            self.assertEqual(pt.main(["check", "--base", self.repo.base, "--root", self.repo.root,
                                      "--body", body]), 1)

    def test_main_fails_and_counts_by_rule(self):
        self.repo.append("README.md", "a \u2014\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = pt.main(["check", "--base", self.repo.base, "--root", self.repo.root])
        self.assertEqual(code, 1)
        self.assertIn("public text: 1 refusal(s) (dash 1, closing-keyword 0, dependent 0, ordinal 0, parity 0)",
                      out.getvalue())

    FRAGMENT = "changelog.d/20261219T000000Z-a-change.md"
    ROW = "- A row of the divergence list.\n"

    def test_a_fragment_with_a_changed_divergence_list_and_no_parity_note_is_refused(self):
        self.repo.write(self.FRAGMENT, "### Fixed: a change\n\n- **What changed.** It.\n")
        self.repo.write(pt.DIVERGENCES, self.ROW)
        self.repo.commit(MESSAGE)
        found = self.repo.check()
        self.assert_refused(found, f"{self.FRAGMENT}: parity: ", pt.DIVERGENCES)
        self.assertEqual(len(found), 1, found)

    def test_a_fragment_holding_the_parity_note_or_no_fragment_passes(self):
        self.repo.write(pt.DIVERGENCES, self.ROW)
        self.assertEqual(self.repo.check(), [], "a change to the list alone")
        self.repo.write(self.FRAGMENT, f"### Fixed: a change\n\n{pt.PARITY}\n\nThe reference.\n")
        self.assertEqual(self.repo.check(), [], "a fragment with the note, untracked")
        self.repo.commit(MESSAGE)
        self.assertEqual(self.repo.check(), [], "a fragment with the note, committed")

    def test_a_fragment_with_no_change_to_the_divergence_list_passes(self):
        self.repo.write(self.FRAGMENT, "### Fixed: a change\n")
        self.repo.commit(MESSAGE)
        self.assertEqual(self.repo.check(), [])

    # The ordinal formed from the word for one, spelled apart here so this file's own lines
    # carry none of it.
    ONE = "fir" + "st"

    def test_the_ordinal_added_in_prose_is_refused_in_each_case(self):
        self.repo.append("README.md", f"the {self.ONE} step\n{self.ONE.capitalize()}ly, this\n")
        found = self.repo.check()
        self.assert_refused(found, "README.md:2: ordinal")
        self.assert_refused(found, "README.md:3: ordinal")
        self.assertEqual(len(found), 2, found)

    def test_the_ordinal_in_a_code_span_a_fence_or_code_is_not_refused(self):
        self.repo.append("README.md", f"`v.{self.ONE}()` reads it\n```rust\nlet a = v.{self.ONE}();\n```\n"
                         f"a {self.ONE}hand word and an un{self.ONE} one\n")
        self.repo.write("src/a.rs", f"let a = v.{self.ONE}(); // the opening one\n"
                        f"let u = \"https://x.invalid/{self.ONE}\";\n")
        self.repo.write("tools/a.py", f"x = \"see #5 {self.ONE}\"\n")
        self.assertEqual(self.repo.check(), [])

    def test_the_ordinal_in_a_comment_of_code_is_refused(self):
        self.repo.write("src/b.rs", f"let b = 1; // the {self.ONE} one\n/// The {self.ONE} item.\n")
        self.repo.write("tools/b.py", f"y = 2  # the {self.ONE} one\n")
        self.repo.write("tools/b.toml", f"# the {self.ONE} key\nkey = \"{self.ONE}\"\n")
        found = self.repo.check()
        self.assertEqual(sorted(found), ["src/b.rs:1: ordinal: 'fir" + "st': write \"opening\" or \"earliest\"",
                                         "src/b.rs:2: ordinal: 'fir" + "st': write \"opening\" or \"earliest\"",
                                         "tools/b.py:1: ordinal: 'fir" + "st': write \"opening\" or \"earliest\"",
                                         "tools/b.toml:1: ordinal: 'fir" + "st': write \"opening\" or \"earliest\""])

    def test_the_ordinal_in_a_recorded_vector_is_not_refused(self):
        self.repo.write("tests/vectors/x.json", f'{{"note": "the {self.ONE} row"}}\n')
        self.assertEqual(self.repo.check(), [])

    def test_a_message_and_a_body_are_read_for_the_ordinal_but_a_bots_are_not(self):
        self.repo.commit(f"docs: the {self.ONE} change\n\n```\n{self.ONE}\n```\n\n" + TRAILER)
        body = self.write_body(f"the {self.ONE} body\n`{self.ONE}` quoted\n")
        found = self.repo.check(body)
        self.assert_refused(found, "message line 1: ordinal")
        self.assert_refused(found, f"{body}:1: ordinal")
        self.assertEqual(len(found), 2, found)
        self.assertEqual(self.repo.check(body, bot=True), [])


# The lines of the `public text` step of `ci.yml` that choose, for each event, the base the
# added lines are read against, the range of the messages read, the bot's flag and the run.
STEP_LINES = (
    "          PR_OPENER: ${{ github.event.pull_request.user.type }}\n",
    "          bot=()\n          if [ \"$PR_OPENER\" = Bot ]; then bot=(--bot); fi\n",
    "          case \"$GITHUB_EVENT_NAME\" in\n"
    "            pull_request) base=\"$(git rev-parse 'HEAD^1')\"; messages=\"$base..HEAD^2\" ;;\n"
    "            merge_group) base=\"$GROUP_BASE\"; messages=\"$base..HEAD\" ;;\n"
    "            *) base=\"$PUSHED_OVER\"; messages=\"$base..HEAD\" ;;\n"
    "          esac\n",
    "          python3 -B .github/scripts/public_text.py check --base \"$base\" --messages \"$messages\""
    " ${body[@]+\"${body[@]}\"} ${bot[@]+\"${bot[@]}\"}\n",
)


def step_refusals(ci):
    """What the `public text` step of a `ci.yml` text lacks: each pinned line not in its block,
    and any other assignment of `base` or `messages` in it."""
    found = re.search(r"^      - name: public text\n(.*?)(?=^      - name: )", ci, re.MULTILINE | re.DOTALL)
    if not found:
        return ["no `public text` step"]
    step = found.group(1)
    out = [f"the step lacks the line(s): {line.strip()}" for line in STEP_LINES if line not in step]
    pinned = "".join(STEP_LINES)
    for line in step.splitlines():
        if re.search(r"(?:^|[\s;])(?:base|messages)=", line) and line + "\n" not in pinned \
                and not any(line in block for block in STEP_LINES):
            out.append(f"the step sets its base or range elsewhere: {line.strip()}")
    return out


class TheStep(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(TREE, ".github/workflows/ci.yml"), encoding="utf-8") as handle:
            self.ci = handle.read()

    def test_the_step_chooses_each_events_base_and_range_by_its_pinned_lines(self):
        self.assertEqual(step_refusals(self.ci), [])

    def test_a_base_that_is_the_head_is_refused(self):
        plants = [
            ("base=\"$(git rev-parse 'HEAD^1')\"", "base=\"$(git rev-parse HEAD)\""),
            ("merge_group) base=\"$GROUP_BASE\"", "merge_group) base=HEAD"),
            ("*) base=\"$PUSHED_OVER\"", "*) base=HEAD"),
            ("messages=\"$base..HEAD^2\"", "messages=\"HEAD..HEAD\""),
            ("          esac\n", "          esac\n          base=HEAD\n"),
            ("if [ \"$PR_OPENER\" = Bot ]", "if [ \"$PR_OPENER\" != User ]"),
            (" ${bot[@]+\"${bot[@]}\"}\n", " --bot\n"),
        ]
        start = self.ci.index("      - name: public text\n")
        end = self.ci.index("      - name: ", start + 1)
        step = self.ci[start:end]
        for old, new in plants:
            self.assertEqual(step.count(old), 1, old)
            planted = self.ci[:start] + step.replace(old, new) + self.ci[end:]
            self.assertNotEqual(step_refusals(planted), [], new)


if __name__ == "__main__":
    unittest.main()
