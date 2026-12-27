"""The Release page generator and the front pages' reconciler on recorded answers.

`fixtures/front_pages/` is a world in which every `check` rule passes; each test copies it,
plants one change and reads the verdict, so every rule is seen RED on a planted answer and
green on the recorded one. No test reaches the network.
"""

import contextlib
import io
import json
from pathlib import Path
import re
import shutil
import tempfile
import unittest
from unittest import mock

import front_pages as fp

WORLD = Path(__file__).resolve().parent / "fixtures" / "front_pages"


class World(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="front-pages-"))
        shutil.copytree(WORLD, self.dir / "w")
        self.root = self.dir / "w"
        self.addCleanup(shutil.rmtree, self.dir)
        # the reconciler's pause before its second read of a source (#886): none in a test
        pause = mock.patch.object(fp, "RETRY_PAUSE", 0, create=True)
        pause.start()
        self.addCleanup(pause.stop)

    def source(self):
        return fp.Offline(self.root)

    def edit(self, name, change):
        path = self.root / name
        value = change(json.loads(path.read_text()))
        if value is not None:
            path.write_text(json.dumps(value))

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def drop(self, name):
        (self.root / name).unlink()

    def lines(self, **kw):
        return fp.check(self.source(), **kw).lines

    def failing(self, rule, **kw):
        return [line for line in self.lines(**kw) if line.startswith(f"FAIL {rule}:")]


class Versions(unittest.TestCase):
    def test_semver_order_puts_a_prerelease_before_its_release(self):
        ordered = ["0.8.6", "0.9.0-beta.1", "0.9.0-beta.2", "0.9.0-beta.10", "0.9.0", "0.10.0"]
        self.assertEqual(sorted(reversed(ordered), key=fp.key), ordered)

    def test_a_range_holds_each_comparator(self):
        self.assertTrue(fp.in_range("0.8.5", "< 0.8.6"))
        self.assertFalse(fp.in_range("0.8.6", "< 0.8.6"))
        self.assertTrue(fp.in_range("0.9.0-beta.7", ">= 0.9.0-beta.1, <= 0.9.0-beta.7"))
        # the lower end is inside the range (the cold read's surviving `>=` to `>` mutation)
        self.assertTrue(fp.in_range("0.9.0-beta.1", ">= 0.9.0-beta.1, <= 0.9.0-beta.7"))
        self.assertFalse(fp.in_range("0.8.6", ">= 0.9.0-beta.1, <= 0.9.0-beta.7"))
        self.assertTrue(fp.in_range("0.8.6", "= 0.8.6"))
        self.assertFalse(fp.in_range("0.8.7", "0.8.6"))
        self.assertFalse(fp.in_range("0.9.0-beta.8", ">= 0.9.0-beta.1, <= 0.9.0-beta.7"))
        self.assertFalse(fp.in_range("0.8.5", None))

    def test_patched_versions_name_the_version_in_any_form(self):
        for text in ("0.8.6", ">= 0.8.6", "0.9.0-beta.8, 0.8.6"):
            self.assertTrue(fp.patched_in("0.8.6", text))
        self.assertFalse(fp.patched_in("0.8.7", ">= 0.8.6"))
        self.assertFalse(fp.patched_in("0.8.6", None))


class NewestStable(unittest.TestCase):
    """The one function that works out the newest stable version (#886's fold)."""

    def test_the_highest_stable_version_with_the_yanked_left_out_886(self):
        versions = ["0.9.0-beta.1", "0.8.8", "0.8.7", "0.8.10", "not-a-version", "v0.9.9"]
        self.assertEqual(fp.newest_stable(versions), "0.8.10")
        self.assertEqual(fp.newest_stable(versions, {"0.8.10"}), "0.8.8")
        self.assertEqual(fp.newest_stable(versions, {"0.8.10", "0.8.8", "0.8.7"}), None)
        self.assertEqual(fp.newest_stable(["1.0.0-rc.1"]), None)
        self.assertEqual(fp.newest_stable([]), None)
        crate = {"versions": [{"num": "0.8.8", "yanked": True}, {"num": "0.8.7", "yanked": False}, {"num": "0.8.6"}]}
        self.assertEqual(fp.yanked(crate), {"0.8.8"})

    def test_flags_and_the_versions_rule_ask_the_one_function_886(self):
        # the class: no other line of the script works the newest stable version out. `max(`
        # over versions stands in `newest_stable` alone, and its two callers are named.
        text = Path(fp.__file__).read_text()
        def body(name):
            return re.search(rf"^(?:    )?def {name}\(.*?(?=^(?:    )?def |^# -----|^class )", text, re.S | re.M).group(0)

        self.assertEqual(len(re.findall(r"\bmax\(", text)), 3)  # newest_stable, the migration cut, the wait
        self.assertIn("max(stable, key=key, default=None)", body("newest_stable"))
        self.assertIn("newest_stable(", body("flags"))
        self.assertIn("newest_stable(", body("versions"))
        self.assertEqual(len(re.findall(r"newest_stable\(", text)), 3)  # its definition and the two callers
        self.assertEqual(len(re.findall(r'\.get\("yanked"\)', text)), 1)  # read in `yanked` alone


class Notes(World):
    def notes(self, tag, run=None):
        return fp.notes(self.source(), tag, run)

    def test_a_stable_patch_page_from_its_section_its_advisory_and_its_run(self):
        self.assertEqual(self.notes("v0.8.7", "7"), (WORLD / "expected" / "notes-v0.8.7.md").read_text())

    def test_the_page_carries_the_section_alone(self):
        text = self.notes("v0.8.7")
        self.assertNotIn("#999", text)  # [Unreleased]
        self.assertNotIn("#800", text)  # 0.8.6's section
        self.assertNotIn("Measured at this tag", text)  # no run given

    def test_a_version_inside_a_published_range_carries_its_notice(self):
        text = self.notes("v0.8.6")
        self.assertTrue(text.startswith("A patch on the 0.8 line."))
        self.assertIn("> Affected by a published advisory: [GHSA-aaaa-bbbb-cccc]", text)
        self.assertIn("patched in 0.8.7.", text)

    def test_a_draft_advisory_never_reaches_a_page(self):
        for tag in ("v0.8.7", "v0.8.6", "v0.9.0-beta.1"):
            text = self.notes(tag)
            self.assertNotIn("GHSA-zzzz", text)
            self.assertNotIn("PLANTED DRAFT", text)

    def test_the_live_call_filters_published_in_its_jq(self):
        self.assertTrue(fp.ADVISORY_JQ.startswith('map(select(.state == "published"))'))
        self.assertNotIn("description", fp.ADVISORY_JQ)

    def test_a_prerelease_page_reads_its_oracle_and_the_combined_slice_from_checks(self):
        text = self.notes("v0.9.0-beta.1", "8")
        self.assertTrue(text.startswith("A prerelease of the 0.9 line, cut from `beta`. To take it: `cargo add bsv-rs@=0.9.0-beta.1`"))
        self.assertIn("- Added: Door::open, the one-input door (#855)", text)
        self.assertIn("- Tests: The door's cells recorded beside the reference (#856).", text)
        self.assertIn("- (#855) Migration: none for a caller of the old door; a caller that matched its words reads the new ones.", text)
        self.assertIn("interpreter): `VERDICTS: 13765 entries, 0 divergences`", text)
        self.assertIn("named reason): `total=5116 run=4121", text)
        self.assertIn("- wasm32 slices that passed: combined; not passed or not recorded: overlay.", text)
        self.assertIn("- Dependents built against this tree: none (the dependent matrix was skipped in this run).", text)
        # job 23's log was never saved: the 502 the live API gave on 2026-11-11
        self.assertIn("- The test suite, Linux stable: not recorded (the log of job 23: HTTP 502).", text)

    def test_the_suite_sums_libtest_and_nextest_lines_and_no_test_named_result(self):
        log = "\n".join([
            "2026-11-04T18:10:36.0046353Z      Summary [  25.326s] 1747 tests run: 1747 passed, 4 skipped",
            "2026-11-04T18:14:29.3623060Z      Summary [ 135.032s] 3281 tests run: 3279 passed, 2 failed, 26 skipped",
            "test result_frame_tests::a ... ok",
            "test result: ok. 295 passed; 0 failed; 128 ignored; 0 measured; 0 filtered out",
        ])
        self.assertEqual(fp.test_sum(log), (1, 2, 5321, 2, 158))
        self.assertIsNone(fp.test_sum("Summary of nothing\ntest result_frame ok"))

    def test_the_suite_in_two_parts_is_the_sum_of_both_logs(self):
        class Two:
            names = {1: "CI / Test Suite (ubuntu-latest, stable; unit and doc tests)",
                     2: "CI / Test Suite (ubuntu-latest, stable; integration tests)",
                     3: "CI / Test Suite (ubuntu-latest, stable)"}
            logs = {1: "Summary [  25.3s] 1747 tests run: 1747 passed, 4 skipped",
                    2: "Summary [ 135.0s] 3281 tests run: 3279 passed, 2 failed, 26 skipped",
                    3: "unit and doc tests: success; integration tests: failure"}

            def run(self, run_id):
                return {"head_branch": "v0.8.7", "html_url": "https://example.invalid/run"}

            def jobs(self, run_id):
                return [{"id": i, "name": n, "status": "completed"} for i, n in self.names.items()]

            def job_log(self, job_id):
                return self.logs[job_id]

        text = "\n".join(fp.measured(Two(), "v0.8.7", "9"))
        self.assertIn("- The test suite, Linux stable: 5,026 passed, 2 failed, 30 ignored or skipped (the sum of 2 nextest summary line(s)).", text)
        # one part missing: the verdict's own job is read, which holds no test line
        del Two.names[2]
        text = "\n".join(fp.measured(Two(), "v0.8.7", "9"))
        self.assertIn("- The test suite, Linux stable: not recorded (no such line in `CI / Test Suite (ubuntu-latest, stable)`'s log).", text)

    def test_the_suite_in_every_part_is_the_sum_of_every_log(self):
        class Parts:
            def __init__(self, parts):
                self.names = [f"CI / Test Suite (ubuntu-latest, stable; {part})" for part in parts]
                self.names.append("CI / Test Suite (ubuntu-latest, stable)")

            def run(self, run_id):
                return {"head_branch": "v0.8.7", "html_url": "https://example.invalid/run"}

            def jobs(self, run_id):
                return [{"id": i, "name": n, "status": "completed"} for i, n in enumerate(self.names)]

            def job_log(self, job_id):
                if job_id == len(self.names) - 1:
                    return "every part: success"
                return f"Summary [ 1.0s] {10 ** job_id} tests run: {10 ** job_id} passed, 1 skipped"

        for unit in fp.UNIT_PARTS:
            for integration in fp.INTEGRATION_PARTS:
                parts = unit + integration
                with self.subTest(parts=parts):
                    text = "\n".join(fp.measured(Parts(parts), "v0.8.7", "9"))
                    self.assertIn(f"- The test suite, Linux stable: {int('1' * len(parts)):,} passed, 0 failed, "
                                  f"{len(parts)} ignored or skipped", text)
                    # any one part missing: the rest is never given as the suite's figure
                    for at in range(len(parts)):
                        text = "\n".join(fp.measured(Parts(parts[:at] + parts[at + 1:]), "v0.8.7", "9"))
                        self.assertIn("- The test suite, Linux stable: not recorded", text)

    def test_a_run_without_the_oracle_says_not_run_on_this_line(self):
        self.assertIn("interpreter): not run on this line (no `CI / sibling` job in this run).", self.notes("v0.8.7", "7"))

    def test_jobs_that_cannot_be_read_are_not_recorded_never_guessed(self):
        self.drop("run/7.jobs.json")
        text = self.notes("v0.8.7", "7")
        self.assertIn("- Every figure of the run: not recorded (the jobs of run 7: HTTP 502).", text)
        self.assertNotIn("passed,", text)

    def test_a_run_that_cannot_be_read_is_not_recorded_and_notes_exits_0(self):
        # the cold re-read's `:476`: `notes --run <id>` on a run it cannot read wrote a traceback
        text = self.notes("v0.8.7", "404")
        self.assertIn("- Every figure of the run: not recorded (run 404 could not be read: run 404: Not Found).", text)
        self.assertIn("- The run: not recorded (run 404).", text)
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            self.assertEqual(fp.main(["--offline", str(self.root), "notes", "v0.8.7", "--run", "404"]), 0)
        self.assertIn("::warning::front_pages: run 404 could not be read", err.getvalue())

    def test_a_log_without_the_line_says_so(self):
        self.write("logs/11.log", "nothing here\n")
        self.assertIn("not recorded (no such line in `CI / vectors`'s log).", self.notes("v0.8.7", "7"))

    def test_a_tag_without_its_section_is_refused(self):
        self.write("tree/v0.8.7/CHANGELOG.md", "## [0.8.6] - 2026-11-11\n")
        with self.assertRaisesRegex(fp.Stop, r"no `## \[0.8.7\]` heading"):
            self.notes("v0.8.7")

    def test_a_section_heading_is_matched_whole(self):
        self.write("tree/v0.8.7/CHANGELOG.md", "## [0.8.70] - 2026-12-01\n### Fixed: x (#1)\n")
        with self.assertRaises(fp.Stop):
            self.notes("v0.8.7")

    def test_the_run_of_another_tag_is_refused(self):
        with self.assertRaisesRegex(fp.Stop, "not of v0.8.7"):
            self.notes("v0.8.7", "8")

    def test_unreadable_advisories_are_not_recorded(self):
        source = self.source()
        with mock.patch.object(fp.Offline, "advisories", side_effect=fp.Unavailable("HTTP 403")):
            text = fp.notes(source, "v0.8.7")
        self.assertIn("- Published advisories: not recorded (HTTP 403).", text)
        # neither a security patch nor a plain one: whether it fixes one is not recorded
        self.assertTrue(text.startswith("A patch on the 0.8 line (whether it fixes a published advisory: not recorded)."))
        self.assertNotIn("No published advisory names this version", text)

    def test_a_version_no_advisory_names_says_published(self):
        self.write("advisories.json", "[]")
        self.assertIn("- No published advisory names this version.", self.notes("v0.8.7"))

    def test_a_minor_names_the_requirement_edit(self):
        self.assertEqual(
            fp.kind_line("0.9.0", []),
            'A minor release: the 0.9 line. To upgrade: set the requirement to `"0.9"` and read the Migration lines below.',
        )

    def test_a_body_past_the_limit_cuts_migration_lines_and_says_how_many(self):
        with mock.patch.object(fp, "BODY_LIMIT", 900):
            text = self.notes("v0.8.7", "7")
        self.assertIn("more Migration line(s): the changelog at the tag has them.", text)
        self.assertNotIn("A caller that passed bytes after the thing", text)


class EveryKindOfTag(World):
    """Every sentence a page can carry is true for every kind of tag (the captain's ruling R3):
    a stable patch that fixes an advisory, one that fixes none, a prerelease, a back-patch below
    the highest stable, an old release inside three ranges, a release with no run id."""

    def notes(self, tag, run=None):
        return fp.notes(self.source(), tag, run)

    def test_a_stable_patch_that_fixes_an_advisory(self):
        text = self.notes("v0.8.7", "7")
        self.assertTrue(text.startswith("A security patch on the 0.8 line."))
        self.assertIn("- Fixes [GHSA-aaaa-bbbb-cccc]", text)
        self.assertNotIn("Affected by", text)

    def test_a_stable_patch_that_fixes_none(self):
        text = self.notes("v0.8.8")
        self.assertTrue(text.startswith("A patch on the 0.8 line. To upgrade: `cargo update -p bsv-rs`"))
        self.assertIn("- No published advisory names this version.", text)
        self.assertNotIn("security", text.splitlines()[0])

    def test_a_prerelease_names_no_other_lines_patch_as_its_own(self):
        text = self.notes("v0.9.0-beta.1")
        self.assertIn("> Affected by a published advisory: [GHSA-aaaa-bbbb-cccc]", text)
        self.assertIn("no patched version on its line yet (patched on another line in 0.8.7).", text)
        self.assertNotIn(", patched in 0.8.7", text)
        self.assertNotIn("Patched in 0.8.7", text)

    def test_a_back_patch_is_a_patch_on_its_own_line(self):
        text = self.notes("v0.7.9")
        self.assertTrue(text.startswith("A security patch on the 0.7 line. To upgrade: `cargo update -p bsv-rs` (a `\"0.7\"` requirement takes it)."))
        self.assertNotIn("stable line", text)
        self.assertIn("- Fixes [GHSA-dddd-eeee-ffff]", text)
        self.assertRegex(text, r"> Affected by a published advisory: \[GHSA-aaaa-bbbb-cccc\]\S* \(medium, CVSS 5.3\), patched in 0\.8\.7\.")
        self.assertEqual(fp.flags(self.source(), "v0.7.9"), "--latest=false")

    def test_an_old_release_inside_three_ranges_names_each_range_patch(self):
        text = self.notes("v0.7.0")
        self.assertTrue(text.startswith("A minor release: the 0.7 line."))
        for ghsa, patched in (("GHSA-aaaa-bbbb-cccc", "0.8.7"), ("GHSA-dddd-eeee-ffff", "0.7.9"), ("GHSA-gggg-hhhh-jjjj", "0.7.1")):
            self.assertIn(f"> Affected by a published advisory: [{ghsa}]", text)
            self.assertRegex(text, rf"> Affected by a published advisory: \[{ghsa}\][^\n]*, patched in {patched}\.")
        self.assertEqual(text.count("> Affected by"), 3)

    def test_a_release_with_no_run_id_has_no_measured_block(self):
        text = self.notes("v0.8.8")
        self.assertNotIn("Measured at this tag", text)
        self.assertNotIn("not recorded", text)

    def test_hand_written_notes_sit_under_the_kind_line(self):
        text = self.notes("v0.8.7")
        lines = text.splitlines()
        self.assertTrue(lines[0].startswith("A security patch on the 0.8 line."))
        self.assertEqual(lines[2], "**In short.** `Thing::read` now refuses bytes after the thing; nothing else moved.")
        self.assertNotIn("# bsv-rs 0.8.7", text)  # the file's title is not repeated
        self.assertLess(text.index("**How it was checked.**"), text.index("## Changes"))
        self.assertNotIn("**In short.**", self.notes("v0.8.8"))  # no file at that tag, nothing placed

    def test_a_dry_runs_hand_notes_stand_in_for_the_tags(self):
        text = fp.notes(self.source(), "v0.8.8", None, "# bsv-rs 0.8.8\n\n**In short.** a dry run.\n")
        self.assertEqual(text.splitlines()[2], "**In short.** a dry run.")


class Advisories(unittest.TestCase):
    """This repository's published advisories or Unavailable, never another database (R2)."""

    def test_gh_is_asked_for_published_alone(self):
        calls = []

        def gh(*args):
            calls.append(args)
            return "[]"

        with mock.patch.object(fp, "gh", side_effect=gh):
            self.assertEqual(fp.Live().advisories(), [])
        self.assertIn("state=published", calls[0][1])
        self.assertEqual(calls[0][-1], fp.ADVISORY_JQ)

    def test_without_a_token_the_same_endpoint_is_asked_unauthenticated_and_filtered(self):
        rows = [
            {"ghsa_id": "GHSA-1", "state": "published", "severity": "medium", "summary": "s", "html_url": "u",
             "cvss": {"score": 5.3}, "description": "published text",
             "vulnerabilities": [{"package": {"name": "bsv-rs"}, "vulnerable_version_range": "< 0.8.6", "patched_versions": "0.8.6"}]},
            {"ghsa_id": "GHSA-2", "state": "draft", "summary": "PLANTED DRAFT TEXT"},
        ]
        urls = []

        def http(url):
            urls.append(url)
            return json.dumps(rows)

        with mock.patch.object(fp, "gh", side_effect=fp.Unavailable("gh api: HTTP 403")), mock.patch.object(fp, "http", side_effect=http):
            got = fp.Live().advisories()
        self.assertEqual(urls, [f"https://api.github.com/repos/{fp.REPO}/security-advisories?state=published&per_page=100"])
        self.assertEqual([a["ghsa_id"] for a in got], ["GHSA-1"])
        self.assertEqual(got[0]["vulnerabilities"][0]["patched_versions"], "0.8.6")
        self.assertNotIn("PLANTED DRAFT", json.dumps(got))
        self.assertNotIn("description", json.dumps(got))

    def test_when_both_fail_it_is_unavailable_never_an_empty_list(self):
        with mock.patch.object(fp, "gh", side_effect=fp.Unavailable("gh api: HTTP 403")), \
                mock.patch.object(fp, "http", side_effect=fp.Unavailable("HTTP 502")):
            with self.assertRaisesRegex(fp.Unavailable, "HTTP 403.*unauthenticated: HTTP 502"):
                fp.Live().advisories()
        for answer in (None,):
            with mock.patch.object(fp, "gh", side_effect=fp.Unavailable("gh")), mock.patch.object(fp, "http", return_value=answer):
                with self.assertRaises(fp.Unavailable):
                    fp.Live().advisories()

    def test_the_global_database_is_never_asked(self):
        with mock.patch.object(fp, "gh", side_effect=fp.Unavailable("gh")), \
                mock.patch.object(fp, "http", side_effect=fp.Unavailable("x")) as http:
            with self.assertRaises(fp.Unavailable):
                fp.Live().advisories()
        self.assertTrue(all("api.github.com/advisories" not in str(c) for c in http.call_args_list))


class Producers(unittest.TestCase):
    """Every pattern the "Measured at this tag" block looks for has its producer in this tree
    (the captain's ruling R10): a renamed job or a changed summary line fails here, on the pull
    request that changes it, not on a tag's page as "not recorded". The patterns are read from
    `front_pages.py`'s own text where it names them, so a pattern moved there is moved here."""

    ROOT = Path(__file__).resolve().parents[2]

    def text(self, path):
        return (self.ROOT / path).read_text()

    def jobs(self, workflow):
        """{job name: job body} of a workflow, the name as GitHub shows it."""
        lines = self.text(workflow).splitlines()
        starts = [i for i, line in enumerate(lines) if re.match(r"^  [A-Za-z0-9_-]+:\s*$", line)]
        out = {}
        for n, i in enumerate(starts):
            body = "\n".join(lines[i:starts[n + 1] if n + 1 < len(starts) else len(lines)])
            named = re.search(r"^    name: (.+)$", body, re.M)
            out[(named.group(1) if named else lines[i].strip()[:-1]).strip()] = body
        return out

    def source(self):
        return self.text(".github/scripts/front_pages.py")

    def test_the_release_names_its_calls_as_the_block_reads_them(self):
        release = self.jobs(".github/workflows/release.yml")
        self.assertIn("uses: ./.github/workflows/ci.yml", release.get("CI", ""))
        self.assertIn("uses: ./.github/workflows/features.yml", release.get("Features", ""))

    def test_the_corpus_summary_line_has_its_producer(self):
        self.assertIn('"=== sdk.scripts.evaluation summary ==="', self.source())
        conformance = self.text("tests/conformance_scripts.rs")
        self.assertIn('println!("=== {name} summary ===");', conformance)
        self.assertIn('summary.print("sdk.scripts.evaluation");', conformance)
        self.assertIn('"total={} run={} passed={}', conformance)
        # the job the block reads it from runs that test with its output shown
        self.assertIn('["CI / vectors", "CI / checks (gates)", "CI / checks"]', self.source())
        ci = self.jobs(".github/workflows/ci.yml")
        runner = [b for n, b in ci.items() if n in ("vectors", "checks (gates)", "checks") and "--test conformance_scripts" in b]
        self.assertTrue(runner, "no vectors or checks job of ci.yml runs --test conformance_scripts")
        self.assertIn("--nocapture", runner[0])

    def test_the_linux_stable_cell_has_its_producer(self):
        self.assertIn('"CI / Test Suite (ubuntu-latest, stable)"', self.source())
        body = self.jobs(".github/workflows/ci.yml").get("Test Suite", "")
        self.assertIn("matrix:", body, "ci.yml has no `Test Suite` job with a matrix")
        matrix = body[body.index("matrix:"):]
        keys = re.findall(r"^        (\w+):", matrix, re.M)
        self.assertEqual(keys[:2], ["os", "rust"])  # GitHub names a cell by its values in this order
        self.assertIn('"ubuntu-latest"', matrix)
        self.assertIn('"stable"', matrix)

    def test_the_suites_parts_have_their_producers(self):
        # the names ci.yml gives the parts, a matrix's `part` and `shard` written out, are a form
        # the reader sums, whole
        ci = self.jobs(".github/workflows/ci.yml")
        head = "Test Suite (${{ matrix.os }}, ${{ matrix.rust }}; "
        found = {}
        for name, body in ci.items():
            if not name.startswith(head):
                continue
            self.assertIn("cargo nextest run", body)
            # macOS's one cell has another form of the name; this is the Linux cells'
            names = [re.sub(r"\$\{\{ matrix\.os == 'macos-15-intel' && (?:'[^']*'|1) \|\| (\S+) \}\}",
                            lambda m: m[1] if m[1].isdigit() else f"${{{{ {m[1]} }}}}",
                            name.removeprefix(head).removesuffix(")"))]
            for key in ("part", "shard"):
                values = re.search(rf"^        {key}: \[(.*)\]$", body, re.M)
                if values:
                    cells = [a or b for a, b in re.findall(r'"([^"]*)"|([^,"\s][^,"]*)', values.group(1))]
                    names = [n.replace(f"${{{{ matrix.{key} }}}}", cell) for n in names for cell in cells]
            found[name] = tuple(names)
        self.assertEqual(len(found), 2, found)
        for forms in (fp.UNIT_PARTS, fp.INTEGRATION_PARTS):
            self.assertEqual(sum(names in forms for names in found.values()), 1, found)

    def test_the_oracle_line_has_its_producer_where_the_line_runs_one(self):
        self.assertIn('["CI / sibling"]', self.source())
        self.assertIn('startswith("VERDICTS:")', self.source())
        if "sibling" in self.jobs(".github/workflows/ci.yml"):
            # the headline's producer: judge_run builds it since #97's judge lane, compare prints it
            self.assertIn('lines.append(f"VERDICTS: {entries} entries, {total} divergences{split}")', self.text(".github/scripts/sibling_harness.py"))

    def test_the_wasm32_slices_have_their_producers(self):
        self.assertIn(r'(?:CI|Features) / wasm32 \((.+)\)', self.source())
        self.assertIn("wasm32 (${{ matrix.consumer }})", self.jobs(".github/workflows/features.yml"))
        ci = self.jobs(".github/workflows/ci.yml")
        combined = 'echo "PASS wasm32 (combined)"' in self.text(".github/workflows/ci.yml")
        self.assertTrue(combined or "wasm32 (${{ matrix.consumer }})" in ci,
                        "ci.yml carries neither the combined slice's PASS line nor a wasm32 matrix job")
        if combined:
            self.assertIn('"PASS wasm32 (combined)"', self.source())

    def test_the_dependents_have_their_producer(self):
        self.assertIn(r'CI / dependent \((.+)\)', self.source())
        self.assertIn("dependent (${{ matrix.id }})", self.jobs(".github/workflows/ci.yml"))


class LiveLog(unittest.TestCase):
    def test_a_log_is_read_with_its_colours_and_an_older_gh_without_the_flag(self):
        calls = []

        def older_gh(*args):
            calls.append(args)
            if "--allow-escape-sequences" in args:
                raise fp.Unavailable("gh api: unknown flag: --allow-escape-sequences")
            return "log"

        with mock.patch.object(fp, "gh", side_effect=older_gh):
            self.assertEqual(fp.Live().job_log(5), "log")
        self.assertEqual(len(calls), 2)
        with mock.patch.object(fp, "gh", side_effect=fp.Unavailable("HTTP 502")):
            with self.assertRaisesRegex(fp.Unavailable, "502"):
                fp.Live().job_log(5)


class Flags(World):
    def test_a_prerelease_never_takes_the_mark(self):
        self.assertEqual(fp.flags(self.source(), "v0.9.0-beta.1"), "--prerelease --latest=false")

    def test_the_highest_stable_takes_the_mark(self):
        self.assertEqual(fp.flags(self.source(), "v0.8.7"), "--latest")
        self.assertEqual(fp.flags(self.source(), "v0.8.8"), "--latest")  # not yet in the answer

    def test_a_back_patch_does_not(self):
        self.assertEqual(fp.flags(self.source(), "v0.8.6"), "--latest=false")
        self.assertEqual(fp.flags(self.source(), "v0.7.9"), "--latest=false")

    def test_a_yanked_version_is_not_the_highest_stable_886(self):
        # crates.io's `max_stable_version` leaves a yanked version out, and so does the mark:
        # after a yank of 0.8.8 the tag below it is the highest stable again
        self.edit("crate.json", lambda c: dict(c, versions=c["versions"] + [{"num": "0.8.8", "yanked": True}]))
        self.assertEqual(fp.flags(self.source(), "v0.8.7"), "--latest")
        # a back-patch below it stays without the mark
        self.assertEqual(fp.flags(self.source(), "v0.8.6"), "--latest=false")
        self.edit("crate.json", lambda c: dict(c, versions=[dict(v, yanked=False) if v["num"] == "0.8.8" else v for v in c["versions"]]))
        self.assertEqual(fp.flags(self.source(), "v0.8.7"), "--latest=false")


    def test_a_tag_whose_own_version_is_yanked_never_takes_the_mark_886(self):
        # the page job run again for a tag crates.io lists as yanked: the version is not
        # crates.io's `max_stable_version`, so its page must not take Latest, highest or not
        self.edit("crate.json", lambda c: dict(c, versions=c["versions"] + [{"num": "0.8.8", "yanked": True}]))
        self.assertEqual(fp.flags(self.source(), "v0.8.8"), "--latest=false")
        # a version the answer does not list yet is counted (the index lagging the publish)
        self.assertEqual(fp.flags(self.source(), "v0.8.9"), "--latest")
        # every stable version yanked: none takes the mark
        self.edit("crate.json", lambda c: dict(c, versions=[dict(v, yanked=True) for v in c["versions"]]))
        self.assertEqual(fp.flags(self.source(), "v0.8.7"), "--latest=false")


class Flaky:
    """A source whose one named method raises `Unavailable` for its leading `times` calls and
    answers after them; every other method is the inner source's."""

    def __init__(self, inner, method, times):
        self.inner, self.method, self.left, self.calls = inner, method, times, 0

    def __getattr__(self, name):
        answer = getattr(self.inner, name)
        if name != self.method:
            return answer

        def counted(*args):
            self.calls += 1
            if self.left > 0:
                self.left -= 1
                raise fp.Unavailable("HTTP 502")
            return answer(*args)

        return counted


class Retry(World):
    """A transient miss is read again before the reconciler goes red (#886)."""

    def test_a_source_that_fails_once_is_read_again_886(self):
        source = Flaky(self.source(), "repo", 1)
        with mock.patch.object(fp, "RETRY_PAUSE", 20, create=True), mock.patch.object(fp.time, "sleep") as sleep:
            result = fp.check(source)
        self.assertEqual(result.lines, self.lines())
        self.assertIn("PASS about: description and homepage are v0.8.7's manifest's (documentation)", result.lines)
        self.assertFalse([line for line in result.lines if "could not read" in line])
        self.assertEqual((result.failed, source.calls), (0, 2))
        sleep.assert_called_once_with(20)

    def test_a_source_that_fails_twice_is_red_once_886(self):
        source = Flaky(self.source(), "repo", 2)
        with mock.patch.object(fp.time, "sleep") as sleep:
            result = fp.check(source)
        self.assertEqual([line for line in result.lines if line.startswith("FAIL")], ["FAIL about: could not read: HTTP 502"])
        self.assertEqual((result.failed, result.pending), (1, 0))
        self.assertEqual(source.calls, 2)  # two calls and no third
        self.assertEqual(sleep.call_count, 1)
        # a source that never answers is still asked twice, no more
        source = Flaky(self.source(), "repo", 9)
        self.assertEqual(fp.check(source).failed, 1)
        self.assertEqual(source.calls, 2)

    def test_a_retried_rule_keeps_nothing_of_its_failed_attempt_886(self):
        # `pages` extends the shared `releases` before `tags()` can raise: the second attempt
        # must start from the state before the failed one, or every page is counted twice.
        # (`versions` reads the tags too, and passes at its own call: the miss is `pages`'.)
        undisturbed = fp.check(self.source())
        calls = {"n": 0}
        inner_tags = self.source().tags

        def tags():
            calls["n"] += 1
            if calls["n"] == 2:  # the second call is `pages`', after `releases` was extended
                raise fp.Unavailable("HTTP 502")
            return inner_tags()

        source = self.source()
        source.tags = tags
        result = fp.check(source)
        self.assertEqual(calls["n"], 3)
        self.assertEqual(result.lines, undisturbed.lines)
        self.assertEqual((result.failed, result.pending), (undisturbed.failed, undisturbed.pending))
        notices = [line for line in result.lines if line.startswith("PASS notices:")]
        self.assertEqual(notices, [line for line in undisturbed.lines if line.startswith("PASS notices:")])
        self.assertEqual(len(notices), 1)
        # a planted page outside an advisory's range would be judged twice from a doubled list:
        # the FAIL lines of a retried run are an undisturbed run's too
        self.edit("releases.json", lambda r: [dict(x, body="") for x in r])
        calls["n"] = 0
        self.assertEqual(fp.check(source).lines, fp.check(self.source()).lines)


class Answers(World):
    """What `guarded` reads again and what it does not (#886's fold): `Unavailable`, whatever
    raised it, is read once more; a 404 a source reads as an answer raises nothing."""

    def counted(self, method):
        source, calls = self.source(), []
        inner = getattr(source, method)

        def call(*args):
            calls.append(args)
            return inner(*args)

        setattr(source, method, call)
        return source, calls

    def test_a_404_read_as_an_answer_is_not_read_again_886(self):
        # docs.rs's 404 for a queued release: one call, no pause, a pending failure
        self.drop("docsrs/0.8.7.status.json")
        source, calls = self.counted("docsrs_status")
        with mock.patch.object(fp.time, "sleep") as sleep:
            result = fp.check(source)
        self.assertEqual(len(calls), 1)
        sleep.assert_not_called()
        self.assertEqual((result.failed, result.pending), (1, 1))
        # no rendered README, no SECURITY.md on a line: answers too
        self.drop("readme/0.8.7.html")
        self.write("security.json", '{"main": true}')
        for method in ("crate_readme", "security_md"):
            source, calls = self.counted(method)
            with mock.patch.object(fp.time, "sleep") as sleep:
                fp.check(source)
            self.assertEqual(len(calls), {"crate_readme": 1, "security_md": 2}[method])  # main and beta, once each
            sleep.assert_not_called()

    def test_crates_io_404_for_the_crate_is_unavailable_and_read_again_886(self):
        # the crate exists: crates.io's 404 for it is the site not answering, never an answer
        self.drop("crate.json")
        source, calls = self.counted("crate")
        with mock.patch.object(fp.time, "sleep") as sleep:
            result = fp.check(source)
        self.assertEqual(len(calls), 2)
        self.assertEqual(sleep.call_count, 1)
        self.assertEqual([line for line in result.lines if line.startswith("FAIL")], ["FAIL versions: could not read: crates.io has no crate"])

    def test_the_live_source_says_which_404_is_an_answer_886(self):
        live = fp.Live()
        with mock.patch.object(fp, "http", return_value=None):
            # the sites' 404s that are answers
            self.assertIsNone(live.docsrs_status("0.8.7"))
            self.assertIsNone(live.docsrs_builds("0.8.7"))
            self.assertIsNone(live.docsrs_index("0.8.7"))
            self.assertIsNone(live.crate_readme("0.8.7"))
            # the crate's own 404 is not
            with self.assertRaises(fp.Unavailable):
                live.crate()
        not_found = mock.Mock(returncode=1, stdout="", stderr="gh: Not Found (HTTP 404)")
        with mock.patch.object(fp.subprocess, "run", return_value=not_found):
            self.assertIsNone(live.latest_release())
            self.assertFalse(live.security_md("beta"))
            for read in (live.repo, live.tags, live.releases):
                with self.assertRaises(fp.Unavailable):
                    read()


class Check(World):
    def test_the_recorded_world_is_green(self):
        lines = self.lines()
        self.assertEqual([line.split(":")[0] for line in lines],
                         ["PASS versions", "PASS pages", "PASS docs.rs", "PASS readme", "PASS security", "PASS about", "PASS notices"])

    def test_versions_red_when_latest_is_another(self):
        self.write("latest_release.json", '{"tag_name": "v0.8.6"}')
        self.assertEqual(len(self.failing("versions")), 1)

    def test_versions_red_when_a_newer_stable_tag_is_unpublished(self):
        self.edit("tags.json", lambda t: t + ["v0.8.8"])
        self.assertEqual(len(self.failing("versions")), 1)

    def test_versions_pending_only_while_the_index_lags_behind_the_page(self):
        # the tag and its page are there, crates.io's index has not caught up: time heals it
        self.edit("tags.json", lambda t: t + ["v0.8.8"])
        self.write("latest_release.json", '{"tag_name": "v0.8.8"}')
        self.assertTrue(self.failing("versions")[0].endswith("(pending: time may heal it)"))
        # Latest on another page is permanent: not pending
        self.write("latest_release.json", '{"tag_name": "v0.8.6"}')
        self.assertFalse(self.failing("versions")[0].endswith("(pending: time may heal it)"))

    def test_versions_permanent_when_crates_io_is_ahead_of_every_tag(self):
        # a publish with no tag: crates.io ahead of the newest stable tag, which is Latest; time
        # heals nothing (the rule re-read's `:757`, the captain's ruling T3 (a))
        self.edit("crate.json", lambda c: dict(c, crate=dict(c["crate"], max_stable_version="0.8.8")))
        failing = self.failing("versions")
        self.assertEqual(len(failing), 1)
        self.assertFalse(failing[0].endswith("(pending: time may heal it)"), failing[0])

    def yank_the_newest(self):
        """0.8.8 published, tagged and paged, then yanked: crates.io's figure is 0.8.7 again."""
        self.edit("crate.json", lambda c: dict(c, versions=c["versions"] + [{"num": "0.8.8", "yanked": True}]))
        self.edit("tags.json", lambda t: t + ["v0.8.8"])
        self.edit("releases.json", lambda r: r + [dict(next(x for x in r if x["tag_name"] == "v0.8.7"), tag_name="v0.8.8")])

    def test_versions_leave_a_yanked_versions_tag_out_of_the_newest_stable_886(self):
        self.yank_the_newest()
        # Latest back on the page of crates.io's highest stable: the three agree, and the yanked
        # version keeps its tag and its page (`pages` asks for one)
        self.assertEqual(self.failing("versions"), [])
        self.assertEqual(self.failing("pages"), [])
        self.assertIn("PASS versions: crates.io max_stable_version 0.8.7, GitHub Latest v0.8.7, newest stable tag v0.8.7", self.lines())
        # Latest left on the yanked version's page: red and not pending, a hand moves the mark
        self.write("latest_release.json", '{"tag_name": "v0.8.8"}')
        failing = self.failing("versions")
        self.assertEqual(failing, ["FAIL versions: crates.io max_stable_version 0.8.7, GitHub Latest v0.8.8, newest stable tag v0.8.7"])
        # the same tag unyanked is the newest stable tag again
        self.edit("crate.json", lambda c: dict(c, versions=[dict(v, yanked=False) if v["num"] == "0.8.8" else v for v in c["versions"]]))
        self.assertIn("newest stable tag v0.8.8", self.failing("versions")[0])

    def test_pages_red_on_a_missing_page_even_for_a_yanked_version(self):
        self.edit("releases.json", lambda r: [x for x in r if x["tag_name"] != "v0.8.6"])
        self.assertEqual(self.failing("pages"), ["FAIL pages: crates.io serves 0.8.6 and no Release page names v0.8.6 (the tag exists)"])

    def test_pages_red_on_a_draft_alone(self):
        self.edit("releases.json", lambda r: [dict(x, draft=True) if x["tag_name"] == "v0.8.7" else x for x in r])
        self.assertIn("no Release page names v0.8.7", self.failing("pages")[0])

    def test_pages_red_on_a_prerelease_unmarked_and_a_stable_marked(self):
        self.edit("releases.json", lambda r: [dict(x, prerelease=not x["prerelease"]) for x in r])
        self.assertEqual(len(self.failing("pages")), 3)

    def test_pages_tolerate_the_five_untagged_versions_by_name_alone(self):
        self.edit("crate.json", lambda c: dict(c, versions=c["versions"] + [{"num": v, "yanked": False} for v in fp.UNTAGGED]))
        self.assertEqual(self.failing("pages"), [])
        tolerated = [line for line in self.lines() if line.startswith("(pages tolerated by name")]
        self.assertEqual(len(tolerated), 1)
        for version, reason in fp.UNTAGGED.items():
            self.assertIn(f"{version}: {reason}", tolerated[0])
        # any other untagged version is red
        self.edit("crate.json", lambda c: dict(c, versions=c["versions"] + [{"num": "0.3.21", "yanked": False}]))
        self.assertEqual(self.failing("pages"), ["FAIL pages: crates.io serves 0.3.21 and no Release page names v0.3.21 (no tag either)"])

    def test_the_untagged_versions_are_the_five_named_and_no_other(self):
        # the captain's ruling R7: no general baseline; a member gained or lost fails here (T5)
        self.assertEqual(set(fp.UNTAGGED), {"0.3.20", "0.3.19", "0.3.18", "0.3.0", "0.2.0"})

    def test_pages_red_when_a_tolerated_version_gains_a_tag(self):
        self.edit("crate.json", lambda c: dict(c, versions=c["versions"] + [{"num": v, "yanked": False} for v in fp.UNTAGGED]))
        self.edit("tags.json", lambda t: t + ["v0.3.20"])
        failing = self.failing("pages")
        self.assertIn("FAIL pages: crates.io serves 0.3.20 and no Release page names v0.3.20 (the tag exists)", failing)
        self.assertIn("FAIL pages: UNTAGGED names 0.3.20, which now has a tag or a page: drop it", failing)

    def test_pages_red_on_a_page_for_a_version_crates_io_lacks(self):
        self.edit("releases.json", lambda r: r + [{"tag_name": "v0.8.4", "prerelease": False, "draft": False, "body": ""}])
        self.assertEqual(self.failing("pages"), ["FAIL pages: the Release page v0.8.4 names a version crates.io does not serve"])

    def answer(self, case, version="0.8.7"):
        """docs.rs's recorded answer of a kind (docsrs_answers/, read 2026-11-11) planted for
        `version`: its status with the version replaced, its builds page as served."""
        answers = WORLD / "docsrs_answers"
        status = json.loads((answers / f"{case}.status.json").read_text())
        self.write(f"docsrs/{version}.status.json", json.dumps(dict(status, version=version)))
        self.write(f"docsrs/{version}.builds.html", (answers / f"{case}.builds.html").read_text())

    def test_docs_pending_while_queued_docs_rs_answers_404(self):
        self.assertTrue((WORLD / "docsrs_answers" / "queued.status.404.txt").read_text().startswith("HTTP 404\n"))
        self.drop("docsrs/0.8.7.status.json")
        self.assertEqual(self.failing("docs.rs"), ["FAIL docs.rs: no build of 0.8.7 yet (docs.rs has no release: queued) (pending: time may heal it)"])

    def test_docs_pending_while_its_build_is_in_progress(self):
        # the strength re-read's F-1: `doc_status: false` for a release docs.rs is building
        self.answer("building")
        self.assertEqual(self.failing("docs.rs"), ["FAIL docs.rs: the build of 0.8.7 is not finished (in progress) (pending: time may heal it)"])

    def test_docs_red_and_permanent_on_a_failed_build(self):
        self.answer("failed")
        self.assertEqual(self.failing("docs.rs"), ["FAIL docs.rs: the build of 0.8.7 did not succeed: All builds failed"])

    def test_docs_green_on_a_built_answer(self):
        self.answer("built")
        self.assertEqual(self.failing("docs.rs"), [])

    def test_docs_pending_when_the_builds_page_lists_no_build(self):
        self.answer("failed")
        self.drop("docsrs/0.8.7.builds.html")
        self.assertTrue(self.failing("docs.rs")[0].endswith("(none recorded) (pending: time may heal it)"))

    def test_docs_modules_not_judged_for_a_manifest_that_did_not_ask_for_every_feature(self):
        # the strength re-read's F-2: 0.8.6's manifest carries no `[package.metadata.docs.rs]`, so
        # docs.rs shows its default modules forever; the rule says so by name (T4)
        self.write("docsrs/0.8.7.html", '<a class="mod" href="error/index.html">error</a>')
        manifest = (WORLD / "tree/v0.8.7/Cargo.toml").read_text()
        self.write("tree/v0.8.7/Cargo.toml", manifest.split("\n[package.metadata.docs.rs]")[0] + "\n")
        lines = self.lines()
        self.assertIn("PASS docs.rs: 0.8.7 built; not judged: 0.8.7's manifest does not ask docs.rs for every feature", lines)
        self.write("tree/v0.8.7/Cargo.toml", manifest.replace("all-features = true", "all-features = false"))
        self.assertIn("PASS docs.rs: 0.8.7 built; not judged: 0.8.7's manifest does not ask docs.rs for every feature", self.lines())
        # no manifest at the tag in this checkout: nothing asked, not judged
        self.drop("tree/v0.8.7/Cargo.toml")
        self.assertIn("PASS docs.rs: 0.8.7 built; not judged: 0.8.7's manifest does not ask docs.rs for every feature", self.lines())
        # the manifest that asks is judged
        self.write("tree/v0.8.7/Cargo.toml", manifest)
        self.assertEqual(len(self.failing("docs.rs")), 1)

    def test_docs_red_on_a_module_the_page_lacks(self):
        self.write("docsrs/0.8.7.html", '<a class="mod" href="error/index.html">error</a><a class="mod" href="primitives/index.html">p</a>')
        self.assertEqual(self.failing("docs.rs"), [
            "FAIL docs.rs: 0.8.7's page shows 2 of the 3 public modules; absent: transaction (Cargo.toml's `[package.metadata.docs.rs]`)"])

    def test_readme_red_on_each_version_form_before_examples(self):
        for planted in ("<p>bsv-rs v0.8.7</p>", "<p>tag v0.9.0-beta.1</p>", "<code>cargo add bsv-rs@0.8</code>",
                        "<p>bsv-rs <strong>0.8.7</strong></p>", '<code>bsv-rs = { version = "0.8", features = [] }</code>',
                        '<code>bsv-rs = "=0.8"</code>', "<p>since 0.9.0-beta.1</p>"):
            with self.subTest(planted=planted):
                self.write("readme/0.8.7.html", (WORLD / "readme/0.8.7.html").read_text().replace("<h2 id=\"user-content-examples\"", planted + "<h2 id=\"user-content-examples\"", 1))
                self.assertEqual(len(self.failing("readme")), 1)

    def test_readme_green_on_a_version_after_examples(self):
        self.assertIn("0.7.0", (WORLD / "readme/0.8.7.html").read_text())
        self.assertEqual(self.failing("readme"), [])

    def test_readme_red_without_an_examples_heading(self):
        self.write("readme/0.8.7.html", "<h1>bsv-rs</h1>")
        self.assertIn("no `Examples` heading", self.failing("readme")[0])

    def test_readme_red_and_pending_when_not_rendered(self):
        self.drop("readme/0.8.7.html")
        self.assertTrue(self.failing("readme")[0].endswith("(pending: time may heal it)"))

    def test_readme_not_judged_before_its_first_version(self):
        self.write("readme/0.8.7.html", "<h1>bsv-rs 0.8.7</h1>")
        self.assertEqual(self.failing("readme", readme_from="0.8.8"), [])
        self.assertEqual(len(self.failing("readme", readme_from="0.8.7")), 1)

    def test_security_red_without_the_file_on_a_line(self):
        self.write("security.json", '{"main": false, "beta": true}')
        self.assertEqual(self.failing("security"), ["FAIL security: no SECURITY.md on main"])

    def test_about_red_on_the_description_and_the_homepage(self):
        self.write("repo.json", '{"description": "The best BSV SDK.", "homepage": "https://example.com"}')
        failure = self.failing("about")[0]
        self.assertIn("description", failure)
        self.assertIn("homepage https://example.com is not the manifest's documentation", failure)

    def test_about_reads_homepage_when_the_manifest_has_no_documentation(self):
        self.write("tree/v0.8.7/Cargo.toml", '[package]\nname = "bsv-rs"\ndescription = "A BSV SDK for Rust."\nhomepage = "https://docs.rs/bsv-rs"\n')
        self.assertEqual(self.failing("about"), [])

    def test_notices_red_on_a_page_in_a_range_without_its_advisory(self):
        self.edit("releases.json", lambda r: [dict(x, body="") if x["tag_name"] == "v0.8.6" else x for x in r])
        self.assertIn("v0.8.6 (GHSA-aaaa-bbbb-cccc)", self.failing("notices")[0])

    def test_notices_red_on_a_failed_read_of_the_advisories(self):
        with mock.patch.object(fp.Offline, "advisories", side_effect=fp.Unavailable("HTTP 502")):
            self.assertEqual(self.failing("notices"), ["FAIL notices: could not read: HTTP 502"])

    def test_notices_red_on_the_patched_page_that_does_not_name_its_fix(self):
        # the page of 0.8.7 was made before GHSA-aaaa was published (step 23 (f))
        self.edit("releases.json", lambda r: [dict(x, body="A security patch.") if x["tag_name"] == "v0.8.7" else x for x in r])
        self.assertIn("v0.8.7 (GHSA-aaaa-bbbb-cccc under Fixes)", self.failing("notices")[0])
        # an id in the page that is not a Fixes line does not answer it
        self.edit("releases.json", lambda r: [dict(x, body="> Affected by GHSA-aaaa-bbbb-cccc") if x["tag_name"] == "v0.8.7" else x for x in r])
        self.assertIn("under Fixes", self.failing("notices")[0])

    def test_notices_ignore_a_draft_advisory(self):
        # the planted draft's range holds every page; were it read, every page would be red
        self.assertEqual(self.failing("notices"), [])

    def test_an_unreadable_source_is_red_not_skipped(self):
        with mock.patch.object(fp.Offline, "repo", side_effect=fp.Unavailable("HTTP 502")):
            self.assertEqual(self.failing("about"), ["FAIL about: could not read: HTTP 502"])
        self.drop("crate.json")
        self.assertEqual(self.failing("versions"), ["FAIL versions: could not read: crates.io has no crate"])

    def test_the_command_exits_red_and_waits_only_on_pending(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(fp.main(["--offline", str(self.root), "check"]), 0)
        self.assertTrue(out.getvalue().endswith("PASS: 0 failure(s)\n"))
        self.drop("docsrs/0.8.7.status.json")
        out = io.StringIO()
        with mock.patch.object(fp.time, "sleep") as sleep, contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            with mock.patch.object(fp.time, "monotonic", side_effect=[0, 0, 0, 500, 500]):
                # a release that published is not red for the clock: pending alone after the
                # wait ends with a warning naming it and exit 0 (the captain's ruling R11)
                self.assertEqual(fp.main(["check", "--offline", str(self.root), "--wait", "300"]), 0)
            self.assertEqual(sleep.call_count, 1)
        self.assertIn("::warning::FAIL docs.rs: no build of 0.8.7 yet (docs.rs has no release: queued) (pending: time may heal it)", out.getvalue())
        self.assertTrue(out.getvalue().endswith("left to a dispatch of front-pages.yml\n"))
        # without a wait (the dispatch's default) the same answer is red
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(fp.main(["check", "--offline", str(self.root)]), 1)
        shutil.copy(WORLD / "docsrs/0.8.7.status.json", self.root / "docsrs/0.8.7.status.json")
        self.write("security.json", '{"main": false, "beta": true}')
        with mock.patch.object(fp.time, "sleep") as sleep, contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with mock.patch.object(fp.time, "monotonic", side_effect=[0, 0, 0, 500, 500]):
                self.assertEqual(fp.main(["check", "--offline", str(self.root), "--wait", "300"]), 1)
            sleep.assert_not_called()  # a permanent miss waits for nothing

    def test_a_mixed_failure_after_the_wait_is_red(self):
        # one failure time heals beside one it does not: red, never the warning's exit 0 (the
        # captain's rulings R11 and T2; the mutation `pending > 0` survived until this test)
        self.drop("docsrs/0.8.7.status.json")
        self.write("security.json", '{"main": false, "beta": true}')
        out = io.StringIO()
        with mock.patch.object(fp.time, "sleep"), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            with mock.patch.object(fp.time, "monotonic", side_effect=[0, 0, 0, 500, 500]):
                self.assertEqual(fp.main(["check", "--offline", str(self.root), "--wait", "300"]), 1)
        self.assertNotIn("::warning::", out.getvalue())
        self.assertTrue(out.getvalue().endswith("FAIL: 2 failure(s)\n"), out.getvalue())


class Again(World):
    """`notes` and `flags` read a source that did not answer once more (#909): one 5xx in the
    page job, after the publish, is not a missing figure or a stopped page."""

    def test_flags_reads_crates_io_again_after_one_miss_909(self):
        source = Flaky(self.source(), "crate", 1)
        with mock.patch.object(fp, "RETRY_PAUSE", 20), mock.patch.object(fp.time, "sleep") as sleep:
            self.assertEqual(fp.flags(source, "v0.8.7"), "--latest")
        self.assertEqual(source.calls, 2)
        sleep.assert_called_once_with(20)
        # a prerelease reads nothing, so it waits for nothing
        source = Flaky(self.source(), "crate", 9)
        with mock.patch.object(fp.time, "sleep") as sleep:
            self.assertEqual(fp.flags(source, "v0.9.0-beta.1"), "--prerelease --latest=false")
        self.assertEqual(source.calls, 0)
        sleep.assert_not_called()

    def test_flags_with_crates_io_unreadable_twice_is_one_line_and_exit_1_909(self):
        # no mark is printed: the page job's step stops on the line that reads the flags
        source = Flaky(self.source(), "crate", 9)
        with self.assertRaises(fp.Unavailable):
            fp.flags(source, "v0.8.7")
        self.assertEqual(source.calls, 2)  # two calls and no third
        self.drop("crate.json")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(fp.main(["--offline", str(self.root), "flags", "v0.8.7"]), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(), "front_pages: could not read: crates.io has no crate\n")

    def test_notes_reads_each_source_again_after_one_miss_909(self):
        undisturbed = fp.notes(self.source(), "v0.8.7", "7")
        self.assertNotIn("not recorded (HTTP 502)", undisturbed)
        for method in ("advisories", "run", "jobs", "job_log"):
            source = Flaky(self.source(), method, 1)
            with mock.patch.object(fp, "RETRY_PAUSE", 20), mock.patch.object(fp.time, "sleep") as sleep:
                self.assertEqual(fp.notes(source, "v0.8.7", "7"), undisturbed, method)
            sleep.assert_called_once_with(20)

    def test_notes_with_a_source_unreadable_twice_says_not_recorded_909(self):
        wanted = {
            "advisories": "- Published advisories: not recorded (HTTP 502).",
            "run": "- Every figure of the run: not recorded (run 7 could not be read: HTTP 502).",
            "jobs": "- Every figure of the run: not recorded (HTTP 502).",
        }
        for method, line in wanted.items():
            source = Flaky(self.source(), method, 2)
            with mock.patch.object(fp.time, "sleep") as sleep, contextlib.redirect_stderr(io.StringIO()):
                text = fp.notes(source, "v0.8.7", "7")
            self.assertIn(line, text.splitlines(), method)
            self.assertEqual((source.calls, sleep.call_count), (2, 1), method)


class RaisingResult(fp.Result):
    """A `Result` whose named rule fails with `Unavailable` once, AFTER it wrote its PASS line:
    the shape of a rule that reads a source after it wrote a line or filled a shared list."""

    rule = None

    def __init__(self):
        super().__init__()
        self.raised = False

    def ok(self, rule, text):
        super().ok(rule, text)
        if rule == self.rule and not self.raised:
            self.raised = True
            raise fp.Unavailable("HTTP 502")


class RetryState(World):
    """The four lines of `guarded` no test failed without (#909, the strength read of #898):
    the result's lines put back, crates.io's answer put back, the advisories put back, and
    the pause's figure."""

    def raising(self, rule):
        return mock.patch.object(fp, "Result", type("R", (RaisingResult,), {"rule": rule}))

    def test_a_retried_rule_keeps_no_line_of_its_failed_attempt_909(self):
        undisturbed = fp.check(self.source())
        with self.raising("security"):
            result = fp.check(self.source())
        self.assertEqual(result.lines, undisturbed.lines)
        self.assertEqual(len([line for line in result.lines if line.startswith("PASS security:")]), 1)
        self.assertEqual((result.failed, result.pending), (0, 0))

    def test_a_retried_rule_keeps_no_advisory_of_its_failed_attempt_909(self):
        # `notices` fills the shared `advisories` before it writes its line: read twice from a
        # list not put back, the line would count every published advisory twice
        undisturbed = fp.check(self.source())
        with self.raising("notices"):
            result = fp.check(self.source())
        self.assertEqual(result.lines, undisturbed.lines)
        self.assertEqual(len([line for line in result.lines if line.endswith("names it (3 published)")]), 1)

    def test_versions_failing_twice_leaves_no_answer_of_crates_io_behind_909(self):
        # the earlier attempt read crates.io and then failed at GitHub; the second fails at
        # crates.io. The rules after `versions` must not run on the answer of an attempt that
        # was given up: they need crates.io's answer, and this pass has none.
        source = Flaky(self.source(), "latest_release", 1)
        calls = {"n": 0}
        inner_crate = self.source().crate

        def crate():
            calls["n"] += 1
            if calls["n"] == 2:
                raise fp.Unavailable("HTTP 502")
            return inner_crate()

        source.inner.crate = crate
        result = fp.check(source)
        self.assertEqual(result.lines, [
            "FAIL versions: could not read: HTTP 502",
            "(the rules after `versions` need crates.io's answer)",
        ])
        self.assertEqual((calls["n"], result.failed, result.pending), (2, 1, 0))


class Pause(unittest.TestCase):
    """The pause's own figure, which every other test patches (#909)."""

    def test_the_pause_is_the_figure_the_module_states_909(self):
        self.assertEqual(fp.RETRY_PAUSE, 20)
        source = Path(fp.__file__).read_text()
        rules = re.findall(r'^    guarded\("([a-z.]+)", ', source, re.M)
        self.assertEqual(rules, ["versions", "pages", "docs.rs", "readme", "security", "about", "notices"])
        # the module's words on `--wait` name the pause, the rules and their product
        words = " ".join(fp.__doc__.split())
        self.assertIn(f"`RETRY_PAUSE` ({fp.RETRY_PAUSE} s; seven rules, so at most {len(rules) * fp.RETRY_PAUSE} s a pass)", words)
        self.assertIn(f"up to {len(rules) * fp.RETRY_PAUSE} s after it", words)


class ParityHeadings(World):
    def test_a_notes_heading_that_says_nothing_moves_is_called_a_heading_909(self):
        # the page counts `### Notes` headings; one of them may say that no behaviour moves, so
        # the line says "heading(s)" and what is counted, never "N parity note(s)"
        self.write("tree/v0.8.7/CHANGELOG.md", "\n".join([
            "## [0.8.7] - 2026-11-11", "",
            "### Fixed: a thing (#1)", "", "It was wrong.", "",
            "### Notes: cross-SDK parity", "", "The reference does the same.", "",
            "### Changed: a gate (#2)", "", "It judges now.", "",
            "### Notes: cross-SDK parity (#2)", "", "No SDK behaviour moves.", "",
        ]))
        text = fp.notes(self.source(), "v0.8.7")
        self.assertIn("The section carries 2 `### Notes` heading(s) on cross-SDK parity "
                      "(one that says nothing moves is counted too); the changelog at the tag has them.", text.splitlines())
        self.assertNotIn("note(s)", text)


class Notices(World):
    """`notices` (#1026): the lines `check`'s rule asks for, written at the top of a page, the
    rest of its body byte for byte; dry unless asked to apply."""

    STRIPPED = {"v0.9.0-beta.1": "Hand notes of a prerelease.\r\n\r\nNo published advisory names this version.",
                "v0.8.7": "A security patch on the 0.8 line.\n\n## Advisories\n\n- No published advisory names this version.\n",
                "v0.8.6": "## Changes\n\n- a thing (#1)"}

    def strip(self):
        self.edit("releases.json", lambda r: [dict(x, body=self.STRIPPED.get(x["tag_name"], x["body"])) for x in r])

    def run_notices(self, **kw):
        lines = []
        code = fp.write_notices(self.source(), out=lines.append, **kw)
        return code, lines

    def bodies(self):
        return {r["tag_name"]: r["body"] for r in json.loads((self.root / "releases.json").read_text())}

    def test_the_dry_run_prints_each_pages_lines_and_writes_nothing_1026(self):
        self.strip()
        before = (self.root / "releases.json").read_bytes()
        code, lines = self.run_notices()
        self.assertEqual(code, 0)
        self.assertEqual((self.root / "releases.json").read_bytes(), before)
        self.assertFalse((self.root / "edits.json").exists())
        self.assertIn("WOULD WRITE v0.8.7: 1 line(s)", lines)
        self.assertIn("WOULD WRITE v0.8.6: 1 line(s)", lines)
        self.assertIn("WOULD WRITE v0.9.0-beta.1: 1 line(s)", lines)
        self.assertEqual(lines[-1], "PASS: 3 page(s) to write (dry: nothing written; --apply writes), 0 failure(s)")
        self.assertTrue(self.failing("notices"))

    def test_apply_turns_the_rule_green_and_keeps_every_other_byte_1026(self):
        self.strip()
        self.assertTrue(self.failing("notices"))
        code, lines = self.run_notices(apply=True)
        self.assertEqual(code, 0, lines)
        self.assertEqual(self.failing("notices"), [])
        bodies = self.bodies()
        for tag, old in self.STRIPPED.items():
            block, rest = fp.split_notice(bodies[tag])
            self.assertEqual(rest, old)
            self.assertTrue(block.startswith(fp.NOTICE_OPEN + "\n" + fp.NOTICE_HEAD + "\n"))
        self.assertIn("- Fixes [GHSA-aaaa-bbbb-cccc](https://github.com/example/bsv-rs/security/advisories/GHSA-aaaa-bbbb-cccc)"
                      " (medium, CVSS 5.3): bsv-rs: Thing::read kept bytes after the thing.", bodies["v0.8.7"].splitlines())
        self.assertIn("> Affected by a published advisory: [GHSA-aaaa-bbbb-cccc](https://github.com/example/bsv-rs/security/advisories/"
                      "GHSA-aaaa-bbbb-cccc) (medium, CVSS 5.3), patched in 0.8.7.", bodies["v0.8.6"].splitlines())
        # the draft page is no page: never written
        self.assertEqual(bodies["v0.8.5"], "a draft page is no page")
        self.assertEqual(sum(line.startswith("READ BACK ") for line in lines), 3)

    def test_the_latest_mark_is_passed_as_it_stands_1026(self):
        self.strip()
        self.run_notices(apply=True)
        edits = {e["tag"]: e["make_latest"] for e in json.loads((self.root / "edits.json").read_text())}
        self.assertEqual(edits, {"v0.9.0-beta.1": False, "v0.8.7": True, "v0.8.6": False})
        self.assertEqual(self.source().latest_release(), "v0.8.7")

    def test_a_second_run_writes_nothing_1026(self):
        self.strip()
        self.run_notices(apply=True)
        after = (self.root / "releases.json").read_bytes()
        code, lines = self.run_notices(apply=True)
        self.assertEqual((code, lines), (0, ["PASS: 0 page(s) written, 0 failure(s)"]))
        self.assertEqual((self.root / "releases.json").read_bytes(), after)

    def test_a_page_that_names_its_advisories_is_left_alone_1026(self):
        before = (self.root / "releases.json").read_bytes()
        self.assertEqual(self.run_notices(apply=True), (0, ["PASS: 0 page(s) written, 0 failure(s)"]))
        self.assertEqual((self.root / "releases.json").read_bytes(), before)

    def test_a_later_advisory_rewrites_the_block_alone_1026(self):
        self.strip()
        self.run_notices(apply=True)
        first = fp.split_notice(self.bodies()["v0.8.6"])
        self.edit("advisories.json", lambda a: a + [{
            "ghsa_id": "GHSA-kkkk-mmmm-nnnn", "state": "published", "severity": "low", "score": None,
            "summary": "bsv-rs: a later one", "html_url": "https://github.com/example/bsv-rs/security/advisories/GHSA-kkkk-mmmm-nnnn",
            "vulnerabilities": [{"package": "bsv-rs", "vulnerable_version_range": "<= 0.8.6", "patched_versions": None}]}])
        code, lines = self.run_notices(apply=True, only="v0.8.6")
        self.assertEqual(code, 0, lines)
        block, rest = fp.split_notice(self.bodies()["v0.8.6"])
        self.assertEqual(rest, first[1])
        self.assertIn("GHSA-aaaa-bbbb-cccc", block)
        self.assertIn("> Affected by a published advisory: [GHSA-kkkk-mmmm-nnnn](https://github.com/example/bsv-rs/security/"
                      "advisories/GHSA-kkkk-mmmm-nnnn) (low), no patched version on its line yet.", block.splitlines())
        self.assertEqual(self.failing("notices"), [])

    def test_a_read_back_that_differs_is_red_1026(self):
        self.strip()
        real = fp.Offline.edit_release

        def mangled(source, tag, body, make_latest):
            real(source, tag, body.replace("\r\n", "\n"), make_latest)

        with mock.patch.object(fp.Offline, "edit_release", mangled):
            code, lines = self.run_notices(apply=True)
        self.assertEqual(code, 1)
        self.assertIn("FAIL v0.9.0-beta.1: read back: the rest of the body is not byte-equal to what it was", lines)
        self.assertEqual(lines[-1], "PASS: 3 page(s) written, 1 failure(s)".replace("PASS", "FAIL"))

    def test_a_body_past_the_limit_is_not_written_1026(self):
        self.strip()
        self.edit("releases.json", lambda r: [dict(x, body="x" * fp.BODY_LIMIT) if x["tag_name"] == "v0.8.6" else x for x in r])
        code, lines = self.run_notices(apply=True)
        self.assertEqual(code, 1)
        self.assertTrue(any(line.startswith("FAIL v0.8.6: the body would be ") for line in lines))
        self.assertEqual(self.bodies()["v0.8.6"], "x" * fp.BODY_LIMIT)

    def test_the_command_line_is_dry_by_default_1026(self):
        self.strip()
        before = (self.root / "releases.json").read_bytes()
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(fp.main(["notices", "--offline", str(self.root)]), 0)
        self.assertIn("WOULD WRITE v0.8.6: 1 line(s)", printed.getvalue())
        self.assertEqual((self.root / "releases.json").read_bytes(), before)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(fp.main(["notices", "--offline", str(self.root), "--apply"]), 0)
        self.assertEqual(self.failing("notices"), [])


if __name__ == "__main__":
    unittest.main()
