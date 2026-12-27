#!/usr/bin/env python3
"""The GitHub Release page of a tag, and the reconciler of the front pages.

Two commands (the design reads of 2026-11-11, decisions D7 to D9; RELEASING.md step 5):

`notes <tag> [--run <id>]` prints a Release page's notes, generated, never written by hand:
a line saying what kind of release it is and how to take it; a notice for each PUBLISHED
advisory whose range holds the version; the entries of the tag's own `CHANGELOG.md`
section (each `### ` heading is a sentence: one bullet each, its issue numbers kept; the
`### Notes` headings, the cross-SDK parity ones, are counted, not listed, and the page says
"heading(s)": one whose paragraph says that nothing moves is counted with the rest, #909);
every Migration line of the
section; the published advisories this version fixes and those it is affected by; when a
run id is given, a "Measured at this tag" block read from that run's jobs and logs (the
corpus summary line, the summed `test result:` lines of the Linux stable cell, the script
oracle's `VERDICTS:` line or "not run on this line", the wasm32 slices that passed, the
dependents that were built, the run's URL); and the links. An input it cannot read is
written "not recorded" with the reason, never guessed.

`flags <tag>` prints the `gh release create` flags of the tag: `--prerelease --latest=false`
for a version with a `-`, `--latest` for the newest stable version (`newest_stable`: the
highest stable version of those crates.io lists and the tag's own, a version crates.io
lists as yanked left out, the tag's own included), `--latest=false` for a back-patch (it
must not take the mark).

`notes` and `flags` read a source that did not answer once more after `RETRY_PAUSE` (`again`,
#909): crates.io for `flags`; the advisories, the run, its jobs and each job's log for `notes`.
A second miss is `notes`'s "not recorded" line, and for `flags` one line on stderr and exit 1,
so the page job stops before a page is made with no mark.

`notices [--tag <tag>] [--apply]` writes, on each Release page inside a published advisory's
range or fixing one that does not name it, the lines `check`'s `notices` rule asks for, and
nothing else (#1026): one block at the top of the page's body, between `NOTICE_OPEN` and
`NOTICE_CLOSE`, the rest of the body byte for byte as it was. Dry by default: it prints each
page's lines and writes nothing; with `--apply` it writes each page through the releases API
(the Latest mark passed as it stands, so no page takes or loses it), reads the page back and
is red (exit 1) when the rest of the body, the block, the prerelease or draft flag or the
Latest page is not what it was or what it wrote. A page that already has a block has it
rewritten from the advisories published now; run again, it writes nothing.

`check` is the reconciler, red on any miss (one PASS or FAIL line per rule, exit 1 on a
FAIL): crates.io's `max_stable_version`, GitHub's Latest release and the newest stable
`v*` tag (`newest_stable` again: a tag whose version crates.io lists as yanked is left
out, as crates.io leaves it out of its own figure) agree; every version crates.io serves
(yanked ones too: a lockfile still resolves them) has a Release page, a prerelease marked so, and no page names a version
crates.io lacks; docs.rs built the newest stable version (a release docs.rs answers 404
for, still queued, or whose newest build is in progress is pending; one whose newest build
is recorded failed is not) and, when that tag's manifest asks docs.rs for every feature, its
crate page lists every `pub mod` of `src/lib.rs` at that tag (the tree's modules under
`--all-features`: every public module of the crate is declared at column 0 there, behind
its feature; a manifest that did not ask is `not judged`, said by name); the README
crates.io renders for that version holds no version literal, no `=` pin and no
`version = "` before its `Examples` heading (for versions from `--readme-from` on, the
first release whose README was written to this rule); `SECURITY.md` exists on `main` and on
`beta`; the repository's description equals the manifest's and its homepage the manifest's
`documentation` (else its `homepage`); every Release page whose version lies in a
published advisory's range names that advisory. `--wait <seconds>` polls while the only
failures are ones time heals (docs.rs queued or building, crates.io behind the newest
stable tag), up to the bound; after it, exit 0 with a warning only when every failure left
is one of those, red when any other is. A rule whose source did not answer is read once more
after `RETRY_PAUSE` (20 s; seven rules, so at most 140 s a pass); those pauses are not taken
off `--wait`'s bound, so the pass that crosses the deadline can end up to 140 s after it
plus the time of its reads (an HTTP read times out at 60 s, a `gh` call has no timeout of
its own; the job's `timeout-minutes` bounds both) (#909). It is run by a dispatch
of `front-pages.yml`, a release sitting's last act, never on a schedule (the owner's word of
2026-11-10).

Advisories: PUBLISHED alone. Every advisory call filters on `state == "published"` in its
`--jq`, and reads the id, severity, score, summary, link and ranges; no other state is read.

`--offline <dir>` reads saved answers instead of the network, and `notices --apply` writes its
pages there (`releases.json`, `latest_release.json`, `edits.json`), so a `<dir>` that begins with
`-` is refused (`cli_paths.py`) (the unit tests' fixtures,
`.github/scripts/fixtures/front_pages/`): `tree/<ref>/<path>`, `crate.json`, `tags.json`,
`releases.json`, `latest_release.json`, `advisories.json`, `docsrs/<v>.status.json`,
`docsrs/<v>.builds.html`, `docsrs/<v>.html`, `readme/<v>.html`, `security.json`, `repo.json`, `run/<id>.json`,
`run/<id>.jobs.json`, `logs/<job id>.log`; a missing file is the site's 404.
"""

import argparse
import html
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request

# The modules beside this file are found in its own folder, searched ahead of every other,
# also under `python3 -I`, which leaves a script's folder off the import path. That folder is
# trusted: it is the checkout this script was fetched in and run from, never a tree it is
# pointed at to read or measure.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cli_paths  # noqa: E402

CRATE = "bsv-rs"
REPO = os.environ.get("GITHUB_REPOSITORY") or "Calhooon/bsv-rs"
USER_AGENT = "bsv-rs front_pages.py (https://github.com/Calhooon/bsv-rs)"
# GitHub refuses a release body above 125,000 characters; the notes stay below it
BODY_LIMIT = 120_000
# the first stable version whose README is held to the rule (D1; the hand fix of 2026-11-11)
README_FROM = "0.8.7"
# seconds before a source that did not answer is read once more (`guarded`, #886; `again`, #909)
RETRY_PAUSE = 20
# the published filter, in the call itself: no other state is fetched (the brief's rule)
ADVISORY_JQ = (
    'map(select(.state == "published")) | map({ghsa_id, state, severity, summary, html_url, '
    "score: .cvss.score, vulnerabilities: [.vulnerabilities[]? | {package: .package.name, "
    "vulnerable_version_range, patched_versions}]})"
)
# The versions crates.io serves that have no tag in this repository, so no Release page can be
# made for them (a page needs a tag); the reconciler tolerates these five by name, each with its
# reason, and no other (the captain's ruling R7 of 2026-11-11: no general baseline). Every other
# gap it reports is filled before the next tag.
UNTAGGED = {
    "0.3.20": "published 2026-08-27 with no tag; the changelog's Earlier releases list records it",
    "0.3.19": "published 2026-08-26 with no tag; its changelog section was written, no tag was cut",
    "0.3.18": "published 2026-07-21 with no tag; the changelog's Earlier releases list records it",
    "0.3.0": "published 2026-03-23, before this repository tagged its releases (its earliest tag is v0.3.1)",
    "0.2.0": "published 2026-03-23, before this repository tagged its releases (its earliest tag is v0.3.1)",
}
VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?")
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
STAMP = re.compile(r"^\d{4}-\d\d-\d\dT[0-9:.]+Z ")


class Stop(Exception):
    """A refusal: the tag has no section, the run is another tag's."""


class Unavailable(Exception):
    """A source that did not answer (not a 404)."""


# ---------------------------------------------------------------- versions


def parse(version):
    match = VERSION.fullmatch(version.strip())
    if not match:
        raise ValueError(f"not a version: {version!r}")
    return match


def key(version):
    """Semver order: a prerelease before its release, its identifiers compared by part."""
    major, minor, patch, pre = parse(version).groups()
    if pre is None:
        return (int(major), int(minor), int(patch), 1, ())
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (int(major), int(minor), int(patch), 0, parts)


def is_prerelease(version):
    return parse(version).group(4) is not None


def yanked(crate):
    """The versions crates.io's answer lists as yanked."""
    return {v["num"] for v in crate.get("versions", []) if v.get("yanked")}


def newest_stable(versions, left_out=()):
    """The newest stable version: the highest of `versions` that is a version and no
    prerelease, those of `left_out` (the yanked ones) passed over; None when none is left.

    The one place this script works that version out (#886's fold). crates.io's
    `max_stable_version` leaves a yanked version out, so every figure compared with it, or
    marked from it, must: `flags` (the Latest mark) and `check`'s `versions` rule (the newest
    stable tag) both ask here. The rules after `versions` read crates.io's own figure."""
    stable = [v for v in versions if VERSION.fullmatch(v) and not is_prerelease(v) and v not in left_out]
    return max(stable, key=key, default=None)


def in_range(version, spec):
    """Whether `version` meets every comparator of a GitHub range (`>= a, < b`), by plain
    semver order (a prerelease compared as any version is; the published ranges name the
    prerelease line by its own bounds)."""
    if not spec:
        return False
    for part in spec.split(","):
        match = re.fullmatch(r"\s*(<=|>=|<|>|=)?\s*(\S+)\s*", part)
        if not match:
            raise ValueError(f"not a range: {spec!r}")
        op, bound = match.group(1) or "=", match.group(2)
        a, b = key(version), key(bound)
        if not {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b, "=": a == b}[op]:
            return False
    return True


def patched_in(version, patched):
    """Whether a `patched_versions` text (`0.8.6`, `>= 0.8.6`, a comma list) names the version."""
    for part in (patched or "").split(","):
        bare = re.sub(r"^\s*(<=|>=|<|>|=)?\s*", "", part).strip()
        if bare and VERSION.fullmatch(bare) and key(bare) == key(version):
            return True
    return False


# ---------------------------------------------------------------- sources


def gh(*args):
    done = subprocess.run(["gh", *args], capture_output=True, text=True)
    if done.returncode != 0:
        raise Unavailable(f"gh {' '.join(args[:2])}: {(done.stderr or done.stdout).strip()[:200]}")
    return done.stdout


def http(url):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=60) as answer:
            return answer.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise Unavailable(f"{url}: HTTP {error.code}") from error
    except (urllib.error.URLError, TimeoutError) as error:
        raise Unavailable(f"{url}: {error}") from error


def again(read):
    """`read()`, asked once more after `RETRY_PAUSE` when the source did not answer; the second
    miss is the caller's (#909). For `notes` and `flags`, which read each source outside
    `check`'s `guarded`: one 5xx in the page job, after the publish, must not leave a figure
    "not recorded" or stop the page."""
    try:
        return read()
    except Unavailable:
        time.sleep(RETRY_PAUSE)
    return read()


def published_rows(rows):
    """The shape ADVISORY_JQ gives, from the API's own rows, published alone."""
    out = []
    for row in rows:
        if row.get("state") != "published":
            continue
        out.append({
            "ghsa_id": row.get("ghsa_id"), "state": "published", "severity": row.get("severity"),
            "summary": row.get("summary"), "html_url": row.get("html_url"),
            "score": (row.get("cvss") or {}).get("score"),
            "vulnerabilities": [
                {"package": (v.get("package") or {}).get("name"),
                 "vulnerable_version_range": v.get("vulnerable_version_range"),
                 "patched_versions": v.get("patched_versions")}
                for v in row.get("vulnerabilities") or []
            ],
        })
    return out


def lines_of_json(text):
    return [json.loads(line) for line in text.splitlines() if line.strip()]


class Live:
    """The sites as they answer now."""

    def tree(self, ref, path):
        done = subprocess.run(["git", "show", f"{ref}:{path}"], capture_output=True, text=True)
        return done.stdout if done.returncode == 0 else None

    def crate(self):
        text = http(f"https://crates.io/api/v1/crates/{CRATE}")
        if text is None:
            raise Unavailable(f"crates.io has no crate {CRATE}")
        return json.loads(text)

    def tags(self):
        return lines_of_json(gh("api", "--paginate", f"repos/{REPO}/tags?per_page=100", "--jq", ".[] | .name | tojson"))

    def releases(self):
        jq = ".[] | {tag_name, prerelease, draft, body} | tojson"
        return lines_of_json(gh("api", "--paginate", f"repos/{REPO}/releases?per_page=100", "--jq", jq))

    def latest_release(self):
        try:
            return json.loads(gh("api", f"repos/{REPO}/releases/latest", "--jq", "{tag_name}"))["tag_name"]
        except Unavailable as error:
            if "404" in str(error) or "Not Found" in str(error):
                return None
            raise

    def advisories(self):
        """This repository's PUBLISHED advisories, or Unavailable: never another database.

        Through `gh` (the workflow's token) and, when that call fails, the same endpoint
        unauthenticated (published advisories are public), filtered to published in the
        query and again here. GitHub's global database is not asked: it answered 0 for this
        crate on 2026-11-11, and a page built on it would say no advisory names a version
        that one names (the captain's ruling R2)."""
        try:
            return json.loads(gh("api", f"repos/{REPO}/security-advisories?state=published&per_page=100", "--jq", ADVISORY_JQ))
        except Unavailable as error:
            first = str(error)
        try:
            text = http(f"https://api.github.com/repos/{REPO}/security-advisories?state=published&per_page=100")
        except Unavailable as error:
            raise Unavailable(f"{first}; unauthenticated: {error}") from error
        if text is None:
            raise Unavailable(f"{first}; unauthenticated: HTTP 404")
        return published_rows(json.loads(text))

    def docsrs_status(self, version):
        text = http(f"https://docs.rs/crate/{CRATE}/{version}/status.json")
        return None if text is None else json.loads(text)

    def docsrs_builds(self, version):
        return http(f"https://docs.rs/crate/{CRATE}/{version}/builds")

    def docsrs_index(self, version):
        return http(f"https://docs.rs/{CRATE}/{version}/{CRATE.replace('-', '_')}/index.html")

    def crate_readme(self, version):
        return http(f"https://crates.io/api/v1/crates/{CRATE}/{version}/readme")

    def security_md(self, ref):
        try:
            gh("api", f"repos/{REPO}/contents/SECURITY.md?ref={ref}", "--jq", ".path")
            return True
        except Unavailable as error:
            if "404" in str(error) or "Not Found" in str(error):
                return False
            raise

    def repo(self):
        return json.loads(gh("api", f"repos/{REPO}", "--jq", "{description, homepage}"))

    def release(self, tag):
        jq = "{id, tag_name, prerelease, draft, body}"
        return json.loads(gh("api", f"repos/{REPO}/releases/tags/{tag}", "--jq", jq))

    def edit_release(self, tag, body, make_latest):
        # the body and the Latest mark alone: a PATCH that names no other field leaves it
        release_id = self.release(tag)["id"]
        payload = json.dumps({"body": body, "make_latest": "true" if make_latest else "false"})
        done = subprocess.run(["gh", "api", "-X", "PATCH", f"repos/{REPO}/releases/{release_id}", "--input", "-", "--jq", ".id"],
                              input=payload, capture_output=True, text=True)
        if done.returncode != 0:
            raise Unavailable(f"gh api PATCH {tag}: {(done.stderr or done.stdout).strip()[:200]}")

    def run(self, run_id):
        jq = "{html_url, head_branch, head_sha, check_suite_id}"
        return json.loads(gh("api", f"repos/{REPO}/actions/runs/{run_id}", "--jq", jq))

    def jobs(self, run_id):
        # a run's jobs through its check suite: the jobs endpoint answered 502 for every
        # release run on 2026-11-11, the check runs (one per job, the same id) did not
        suite = self.run(run_id)["check_suite_id"]
        jq = ".check_runs[] | {id, name, status, conclusion} | tojson"
        return lines_of_json(gh("api", "--paginate", f"repos/{REPO}/check-suites/{suite}/check-runs?per_page=100", "--jq", jq))

    def job_log(self, job_id):
        # a job's log carries ANSI colours (CARGO_TERM_COLOR=always), which gh 2.101 refuses to
        # print without this flag; an older gh lacks the flag and prints them
        try:
            return gh("api", "--allow-escape-sequences", f"repos/{REPO}/actions/jobs/{job_id}/logs")
        except Unavailable as error:
            if "unknown flag" not in str(error):
                raise
            return gh("api", f"repos/{REPO}/actions/jobs/{job_id}/logs")


class Offline:
    """Saved answers in a folder, one file per answer; a missing file is a 404."""

    def __init__(self, root):
        self.root = Path(root)

    def _text(self, name):
        path = self.root / name
        return path.read_text() if path.is_file() else None

    def _json(self, name, default=None):
        text = self._text(name)
        return default if text is None else json.loads(text)

    def tree(self, ref, path):
        return self._text(f"tree/{ref}/{path}")

    def crate(self):
        answer = self._json("crate.json")
        if answer is None:
            raise Unavailable("crates.io has no crate")
        return answer

    def tags(self):
        return self._json("tags.json", [])

    def releases(self):
        return self._json("releases.json", [])

    def latest_release(self):
        return (self._json("latest_release.json") or {}).get("tag_name")

    def advisories(self):
        # the saved answer filtered again: a planted draft must never reach the notes
        return [a for a in self._json("advisories.json", []) if a.get("state") == "published"]

    def docsrs_status(self, version):
        return self._json(f"docsrs/{version}.status.json")

    def docsrs_builds(self, version):
        return self._text(f"docsrs/{version}.builds.html")

    def docsrs_index(self, version):
        return self._text(f"docsrs/{version}.html")

    def crate_readme(self, version):
        return self._text(f"readme/{version}.html")

    def security_md(self, ref):
        return bool(self._json("security.json", {}).get(ref))

    def repo(self):
        return self._json("repo.json", {})

    def release(self, tag):
        for release in self._json("releases.json", []):
            if release["tag_name"] == tag:
                return release
        raise Unavailable(f"the release {tag}: Not Found")

    def edit_release(self, tag, body, make_latest):
        rows = self._json("releases.json", [])
        for release in rows:
            if release["tag_name"] == tag:
                release["body"] = body
        (self.root / "releases.json").write_text(json.dumps(rows))
        if make_latest:
            (self.root / "latest_release.json").write_text(json.dumps({"tag_name": tag}))
        edits = self._json("edits.json", [])
        edits.append({"tag": tag, "make_latest": make_latest})
        (self.root / "edits.json").write_text(json.dumps(edits))

    def run(self, run_id):
        answer = self._json(f"run/{run_id}.json")
        if answer is None:
            raise Unavailable(f"run {run_id}: Not Found")
        return answer

    def jobs(self, run_id):
        answer = self._json(f"run/{run_id}.jobs.json")
        if answer is None:
            raise Unavailable(f"the jobs of run {run_id}: HTTP 502")
        return answer

    def job_log(self, job_id):
        text = self._text(f"logs/{job_id}.log")
        if text is None:
            raise Unavailable(f"the log of job {job_id}: HTTP 502")
        return text


# ---------------------------------------------------------------- the changelog


def section(changelog, version):
    """The tag's section: from `## [X.Y.Z]` to the next `## [`."""
    lines = changelog.splitlines()
    head = re.compile(r"^## \[" + re.escape(version) + r"\](\s|$)")
    start = next((i for i, line in enumerate(lines) if head.match(line)), None)
    if start is None:
        raise Stop(f"CHANGELOG.md has no `## [{version}]` heading")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## [")), len(lines))
    return lines[start + 1:end]


def paragraphs(lines):
    """Blocks of a section: a heading alone, a bullet with its continuation lines, a paragraph."""
    blocks, current = [], []
    for line in lines:
        starts = line.startswith("#") or line.startswith("- ") or not line.strip()
        if starts and current:
            blocks.append(" ".join(part.strip() for part in current))
            current = []
        if line.strip():
            current.append(line)
            if line.startswith("#"):
                blocks.append(line.strip())
                current = []
    if current:
        blocks.append(" ".join(part.strip() for part in current))
    return blocks


def first_sentence(text, limit=400):
    match = re.match(r"(.+?[.:])(\s|$)", text)
    sentence = match.group(1) if match else text
    if len(sentence) > limit:
        sentence = sentence[:limit].rsplit(" ", 1)[0] + " (cut; the changelog has the rest)"
    return sentence


def entries(lines):
    """(entries, `### Notes` headings counted, migrations): each `### ` heading a bullet; a bare kind
    heading (`### Changed`) gives one bullet per top-level bullet under it."""
    out, notes, migrations = [], 0, []
    heading, bare = None, False
    for block in paragraphs(lines):
        if block.startswith("### "):
            heading = block[4:].strip()
            bare = ":" not in heading
            if heading.startswith("Notes"):
                notes += 1
            elif not bare:
                out.append(heading)
            continue
        if block.startswith("#"):
            continue
        if bare and heading and not heading.startswith("Notes") and block.startswith("- "):
            out.append(f"{heading}: {first_sentence(block[2:])}")
        if block.startswith("- Migration."):
            migrations.append((heading, block[2:]))
        elif "Migration:" in block and not (heading or "").startswith("Notes"):
            migrations.append((heading, block[block.index("Migration:"):]))
    return out, notes, migrations


def issues_of(heading):
    found = re.findall(r"#\d+", heading or "")
    return ", ".join(dict.fromkeys(found))


# ---------------------------------------------------------------- the run


def clean(log):
    for raw in log.splitlines():
        yield STAMP.sub("", ANSI.sub("", raw)).rstrip()


def corpus_line(log):
    lines = list(clean(log))
    for i, line in enumerate(lines):
        if line.strip() == "=== sdk.scripts.evaluation summary ===" and i + 1 < len(lines):
            return lines[i + 1].strip()
    return None


def test_sum(log):
    """(libtest's `test result:` lines, nextest's `Summary` lines, passed, failed, ignored or
    skipped), summed over the job's log; None when it holds neither form. The Test Suite runs
    under nextest on `beta` (`N tests run: P passed, F failed, S skipped`) and under
    `cargo test` on `main`, its doc tests under `cargo test` on both."""
    totals, results, summaries = [0, 0, 0], 0, 0
    for line in clean(log):
        line = line.strip()
        match = re.match(r"^test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored", line)
        if match:
            results += 1
            for i in range(3):
                totals[i] += int(match.group(i + 1))
            continue
        match = re.match(r"^Summary \[[^\]]*\] \d+ tests? run: (.*)$", line)
        if match:
            summaries += 1
            for i, word in enumerate(("passed", "failed", "skipped")):
                found = re.search(rf"(\d+) {word}", match.group(1))
                totals[i] += int(found.group(1)) if found else 0
    return (results, summaries, *totals) if results or summaries else None


def verdicts_line(log):
    for line in clean(log):
        if line.strip().startswith("VERDICTS:"):
            return line.strip()
    return None


def measured(source, tag, run_id):
    """The "Measured at this tag" block, from the run's jobs and their logs."""
    try:
        run = again(lambda: source.run(run_id))
    except Unavailable as error:
        # a run it cannot read is not recorded, never a traceback (the cold re-read, `:476`): the
        # page job's grep makes each line a warning of the run, and `notes` exits 0
        print(f"::warning::front_pages: run {run_id} could not be read: {error}", file=sys.stderr)
        return ["## Measured at this tag", "",
                f"- Every figure of the run: not recorded (run {run_id} could not be read: {error}).",
                f"- The run: not recorded (run {run_id}).",]
    if run.get("head_branch") != tag:
        raise Stop(f"run {run_id} is the run of {run.get('head_branch')!r}, not of {tag}")
    out = ["## Measured at this tag", ""]
    try:
        jobs = again(lambda: source.jobs(run_id))
    except Unavailable as error:
        out.append(f"- Every figure of the run: not recorded ({error}).")
        out.append(f"- The run: {run['html_url']}")
        return out
    done = [j for j in jobs if j.get("status", "completed") == "completed"]
    by_name = {j["name"]: j for j in done}

    def log_of(job):
        try:
            return again(lambda: source.job_log(job["id"])), None
        except Unavailable as error:
            return None, str(error)

    def from_job(names, reader, label, absent):
        job = next((by_name[n] for n in names if n in by_name), None)
        if job is None:
            return f"- {label}: {absent}."
        log, why = log_of(job)
        if log is None:
            return f"- {label}: not recorded ({why})."
        found = reader(log)
        if found is None:
            return f"- {label}: not recorded (no such line in `{job['name']}`'s log)."
        return f"- {label}: {found}."

    out.append(from_job(
        # the gates' job is `checks (gates)` since #1773 (`checks` reads its verdict and the
        # scripts' tests'); a run before it named the gates' job `checks`
        ["CI / vectors", "CI / checks (gates)", "CI / checks"],
        lambda log: (lambda line: f"`{line}`" if line else None)(corpus_line(log)),
        "The ts-stack corpus (`tests/conformance_scripts.rs`, every vector run or counted under a named reason)",
        "not recorded (no vectors job in this run)",
    ))

    def tests(log):
        summed = test_sum(log)
        if summed is None:
            return None
        results, summaries, passed, failed, ignored = summed
        parts = [f"{results} `test result:` line(s)"] if results else []
        parts += [f"{summaries} nextest summary line(s)"] if summaries else []
        return f"{passed:,} passed, {failed:,} failed, {ignored:,} ignored or skipped (the sum of {' and '.join(parts)})"

    # the suite runs in parts behind the context `Test Suite (ubuntu-latest, stable)`, whose own
    # job runs no test: the figure is the sum of the parts' logs; a run before the split ran every
    # test in the job of that name
    parts = suite_parts(by_name)
    if parts:
        label = "The test suite, Linux stable"
        logs = [log_of(job) for job in parts]
        why = next((why for log, why in logs if log is None), None)
        if why is not None:
            out.append(f"- {label}: not recorded ({why}).")
        else:
            found = tests("\n".join(log for log, _ in logs))
            out.append(f"- {label}: {found}." if found else
                       f"- {label}: not recorded (no such line in the parts' logs).")
    else:
        out.append(from_job(
            ["CI / Test Suite (ubuntu-latest, stable)"], tests,
            "The test suite, Linux stable", "not recorded (no Linux stable cell in this run)",
        ))
    out.append(from_job(
        ["CI / sibling"],
        lambda log: (lambda line: f"`{line}`" if line else None)(verdicts_line(log)),
        "The script oracle (bsv-script-lean, a Lean specification of bitcoin-sv's script interpreter)",
        "not run on this line (no `CI / sibling` job in this run)",
    ))

    passed, other = [], []
    for job in done:
        match = re.fullmatch(r"(?:CI|Features) / wasm32 \((.+)\)", job["name"])
        if match:
            (passed if job.get("conclusion") == "success" else other).append(match.group(1))
    checks = by_name.get("CI / checks (gates)") or by_name.get("CI / checks")
    if checks is not None and "combined" not in passed + other:
        log, why = log_of(checks)
        if log is None:
            other.append(f"combined: not recorded ({why})")
        elif any(line.strip() == "PASS wasm32 (combined)" for line in clean(log)):
            passed.append("combined")
        else:
            other.append(f"combined: no `PASS wasm32 (combined)` line in `{checks['name']}`")
    slices = ", ".join(passed) if passed else "none recorded"
    out.append(f"- wasm32 slices that passed: {slices}" + (f"; not passed or not recorded: {', '.join(other)}" if other else "") + ".")

    built, skipped, failed_deps = [], 0, []
    for job in done:
        match = re.fullmatch(r"CI / dependent \((.+)\)", job["name"])
        if not match:
            continue
        if job.get("conclusion") == "success":
            built.append(match.group(1))
        elif job.get("conclusion") == "skipped":
            skipped += 1  # a matrix with no entry reports one skipped job, named by its template
        else:
            failed_deps.append(match.group(1))
    if built or failed_deps:
        line = f"- Dependents built against this tree: {len(built)} ({', '.join(sorted(built)) or 'none'})"
        if failed_deps:
            line += f"; not built: {', '.join(sorted(failed_deps))}"
        out.append(line + ".")
    elif skipped:
        out.append("- Dependents built against this tree: none (the dependent matrix was skipped in this run).")
    else:
        out.append("- Dependents built against this tree: not recorded (no dependent job in this run).")
    out.append(f"- The run: {run['html_url']}")
    return out


# ---------------------------------------------------------------- notes


def advisory_label(advisory):
    score = f", CVSS {advisory['score']}" if advisory.get("score") is not None else ""
    return f"[{advisory['ghsa_id']}]({advisory['html_url']}) ({advisory.get('severity') or 'unrated'}{score})"


# The parts the Test Suite's unit and doc tests, and its integration tests, run in: each job's name
# is the context's with the part's after it. The first form a run holds whole is read: the parts
# of ci.yml today, then those of a run made before they were split further
UNIT_PARTS = (("unit tests", "unit tests of the shipped features", "memory, tracing and doc tests"),
              ("unit and doc tests",))
INTEGRATION_PARTS = (tuple(f"integration tests {shard} of 4" for shard in range(1, 5)),
                     ("integration tests",))


def suite_parts(by_name):
    """The jobs of the Linux stable cell's parts, or None when a part is in no form whole."""
    found = []
    for forms in (UNIT_PARTS, INTEGRATION_PARTS):
        names = ([f"CI / Test Suite (ubuntu-latest, stable; {part})" for part in form]
                 for form in forms)
        whole = next((form for form in names if all(name in by_name for name in form)), None)
        if whole is None:
            return None
        found += [by_name[name] for name in whole]
    return found


def ours(advisory):
    return [v for v in advisory.get("vulnerabilities") or [] if v.get("package") in (None, CRATE)]


def touching(version, advisories):
    fixes, affected = [], []
    for advisory in advisories:
        rows = ours(advisory)
        if any(in_range(version, v.get("vulnerable_version_range")) for v in rows):
            affected.append(advisory)
        elif any(patched_in(version, v.get("patched_versions")) for v in rows):
            fixes.append(advisory)
    return fixes, affected


def patched_text(advisory, version):
    """The patch of the range that holds the version, never another range's (a prerelease
    inside `>= 0.9.0-beta.1, <= 0.9.0-beta.7` is not "patched in 0.8.6": its own line has no
    patch yet; the rule read of 2026-11-11, `:570-572`)."""
    rows = [v for v in ours(advisory) if in_range(version, v.get("vulnerable_version_range"))]
    own = sorted({v["patched_versions"] for v in rows if v.get("patched_versions")})
    if own:
        return f"patched in {', '.join(own)}"
    others = sorted({v["patched_versions"] for v in ours(advisory) if v.get("patched_versions")} - set(own))
    elsewhere = f" (patched on another line in {', '.join(others)})" if others else ""
    return f"no patched version on its line yet{elsewhere}"


def kind_line(version, fixes, advisory_error=None):
    """What kind of release the version is and how to take it: true of every kind of tag (a
    back-patch is a patch on its own line, not on "the stable line"; the rule read's `:584`)."""
    major, minor, patch, pre = parse(version).groups()
    line = f"{major}.{minor}"
    if pre:
        # every prerelease is beta's: release.yml's version job admits `vX.Y.Z-beta.N` (on `beta`)
        # and `vX.Y.Z` (on `main`) and refuses every other tag before anything is published (the
        # captain's ruling T7 of 2026-11-11), so "cut from `beta`" is true of every page made here
        return (f"A prerelease of the {line} line, cut from `beta`. To take it: "
                f"`cargo add {CRATE}@={version}` (a stable requirement does not admit a prerelease).")
    if patch == "0":
        return (f"A minor release: the {line} line. To upgrade: set the requirement to `\"{line}\"` "
                "and read the Migration lines below.")
    if advisory_error:
        kind = f"A patch on the {line} line (whether it fixes a published advisory: not recorded)"
    elif fixes:
        kind = f"A security patch on the {line} line"
    else:
        kind = f"A patch on the {line} line"
    return f"{kind}. To upgrade: `cargo update -p {CRATE}` (a `\"{line}\"` requirement takes it)."


def hand_notes(text):
    """A hand-written `docs/releases/<X.Y.Z>.md` without its title line: the plain summary,
    what did not change, how it was checked (docs/releases/README.md)."""
    lines = (text or "").strip("\n").splitlines()
    if lines and lines[0].startswith("# "):
        lines = lines[1:]
    return "\n".join(lines).strip("\n")


def notes(source, tag, run_id=None, hand=None):
    if not tag.startswith("v"):
        raise Stop(f"{tag}: a release tag is v<version>")
    version = tag[1:]
    parse(version)
    changelog = source.tree(tag, "CHANGELOG.md")
    if changelog is None:
        raise Stop(f"{tag}: no CHANGELOG.md at the tag")
    listed, parity, migrations = entries(section(changelog, version))
    try:
        advisories, advisory_error = again(source.advisories), None
    except Unavailable as error:
        advisories, advisory_error = [], str(error)
    fixes, affected = touching(version, advisories)

    out = [kind_line(version, fixes, advisory_error), ""]
    for advisory in affected:
        out.append(f"> Affected by a published advisory: {advisory_label(advisory)}, {patched_text(advisory, version)}.")
    if affected:
        out.append("")
    written = hand if hand is not None else source.tree(tag, f"docs/releases/{version}.md")
    if written is not None and hand_notes(written):
        out += [hand_notes(written), ""]
    out += ["## Changes", ""]
    out += [f"- {entry}" for entry in listed] or ["- The section lists no entry."]
    if parity:
        # "heading(s)", not "note(s)": a `### Notes` heading whose paragraph says that nothing
        # moves is counted with the rest, and the page must not call it a note of a move (#909)
        out += ["", f"The section carries {parity} `### Notes` heading(s) on cross-SDK parity (one that says nothing moves is counted too); the changelog at the tag has them."]
    migration_lines = [f"- {('(' + issues_of(h) + ') ') if issues_of(h) else ''}{text}" for h, text in migrations]
    out += ["", "## Migration", ""]
    out += migration_lines or ["- The section names no Migration line."]
    out += ["", "## Advisories", ""]
    if advisory_error:
        out.append(f"- Published advisories: not recorded ({advisory_error}).")
    for advisory in fixes:
        others = [
            f"`{v['vulnerable_version_range']}` ({'patched in ' + v['patched_versions'] if v.get('patched_versions') else 'no patched version on its line yet'})"
            for v in ours(advisory) if not patched_in(version, v.get("patched_versions"))
        ]
        rest = f" Its other affected range(s): {'; '.join(others)}." if others else ""
        out.append(f"- Fixes {advisory_label(advisory)}: {advisory.get('summary')}.{rest}")
    for advisory in affected:
        said = patched_text(advisory, version)
        out.append(f"- Affected by {advisory_label(advisory)}: {advisory.get('summary')}. {said[0].upper()}{said[1:]}.")
    if not (fixes or affected or advisory_error):
        out.append("- No published advisory names this version.")
    if run_id is not None:
        out += [""] + measured(source, tag, run_id)
    out += ["", (f"[Changelog at {tag}](https://github.com/{REPO}/blob/{tag}/CHANGELOG.md) · "
                 f"[crates.io](https://crates.io/crates/{CRATE}/{version}) · "
                 f"[docs.rs](https://docs.rs/{CRATE}/{version})")]
    body = "\n".join(out) + "\n"
    while len(body) > BODY_LIMIT and migration_lines:
        cut = max(1, len(migration_lines) // 4)
        migration_lines = migration_lines[:-cut]
        start = out.index("## Migration") + 2
        end = out.index("## Advisories") - 1
        shown = len(migration_lines)
        out[start:end] = migration_lines + [f"- {len(migrations) - shown} more Migration line(s): the changelog at the tag has them."]
        body = "\n".join(out) + "\n"
    return body


def flags(source, tag):
    version = tag[1:] if tag.startswith("v") else tag
    if is_prerelease(version):
        return "--prerelease --latest=false"
    # a yanked version is not the newest stable: crates.io's `max_stable_version`, which the
    # reconciler's `versions` rule reads, leaves it out, and the mark must agree with it (#886).
    # The tag's own version is counted beside the listed ones (the index may not show it yet),
    # unless crates.io lists it as yanked: a yanked version never takes the mark.
    crate = again(source.crate)
    newest = newest_stable([v["num"] for v in crate.get("versions", [])] + [version], yanked(crate))
    return "--latest" if newest is not None and key(version) == key(newest) else "--latest=false"


# ---------------------------------------------------------------- check


class Result:
    def __init__(self):
        self.lines, self.failed, self.pending = [], 0, 0

    def ok(self, rule, text):
        self.lines.append(f"PASS {rule}: {text}")

    def fail(self, rule, text, pending=False):
        self.failed += 1
        self.pending += pending
        self.lines.append(f"FAIL {rule}: {text}" + (" (pending: time may heal it)" if pending else ""))


def docsrs_build_state(page):
    """The newest build docs.rs lists on a release's builds page: `in progress` (its
    `build-in-progress` entry), `none recorded` (no page or no entry), else the build's title
    (`All builds succeeded`, `All builds failed`, as docs.rs wrote them on 2026-11-11)."""
    if not page:
        return "none recorded"
    at = page.find("<h4>Builds</h4>")
    rest = page[at:] if at >= 0 else page
    progress = rest.find('class="build-in-progress"')
    built = re.search(r'class="release" title="([^"]*)"', rest)
    if progress >= 0 and (built is None or progress < built.start()):
        return "in progress"
    if built is None:
        return "none recorded"
    return built.group(1)


def asks_every_feature(manifest_text):
    """Whether a manifest asks docs.rs to build every feature (`[package.metadata.docs.rs]`
    with `all-features = true`)."""
    if not manifest_text:
        return False
    try:
        meta = tomllib.loads(manifest_text).get("package", {}).get("metadata", {}).get("docs", {}).get("rs", {})
    except tomllib.TOMLDecodeError:
        return False
    return meta.get("all-features") is True


def readme_before_examples(rendered):
    """The text of a crates.io-rendered README before its `Examples` heading, tags dropped."""
    match = re.search(r"<h2[^>]*>\s*Examples\b", rendered)
    head = rendered[: match.start()] if match else None
    if head is None:
        return None
    return html.unescape(re.sub(r"<[^>]+>", " ", head))


def check(source, readme_from=README_FROM):
    result = Result()

    crate, releases, advisories = {}, [], []

    def guarded(rule, fn):
        # a source that did not answer is asked once more after a pause, and the rule is red
        # only when the second attempt fails too: one 5xx must not redden a release run (#886).
        # A rule can fail midway (`pages` after it extended `releases`, a rule after it wrote
        # lines), so the second attempt starts from the state before the failed one, or the
        # page and notice counts would double. What is read again is `Unavailable`, whatever
        # raised it: a 5xx, a timeout, a failed `gh` call (its 404 of `repo`, `tags` or
        # `releases` and a refused token among them) and crates.io's 404 for the crate, none
        # of which is an answer about a page. A 404 a source reads as an answer (docs.rs's
        # for a queued release, no rendered README, no Latest release, no `SECURITY.md`)
        # raises nothing and is not read again, nor is `Stop`, a refusal.
        before = (list(result.lines), result.failed, result.pending, dict(crate), list(releases), list(advisories))
        try:
            return fn()
        except Unavailable:
            result.lines[:], result.failed, result.pending = list(before[0]), before[1], before[2]
            crate.clear()
            crate.update(before[3])
            releases[:], advisories[:] = before[4], before[5]
            time.sleep(RETRY_PAUSE)
        try:
            fn()
        except Unavailable as error:
            result.fail(rule, f"could not read: {error}")

    def versions():
        crate.update(source.crate())
        stable = crate["crate"].get("max_stable_version")
        latest = source.latest_release()
        # a tag whose version crates.io lists as yanked is not the newest stable tag, as that
        # version is not crates.io's `max_stable_version`: counted, a yank of the highest
        # stable version left this rule red until a higher one was tagged (#886's fold)
        tags = [t[1:] for t in source.tags() if t.startswith("v")]
        newest_tag = newest_stable(tags, yanked(crate))
        said = f"crates.io max_stable_version {stable}, GitHub Latest {latest}, newest stable tag v{newest_tag}"
        if latest == f"v{stable}" and newest_tag == stable:
            result.ok("versions", said)
        else:
            # pending only while crates.io is BEHIND the newest stable tag whose page is Latest
            # (its index lagging); crates.io AHEAD of every tag (a publish with no tag) is
            # permanent, time heals nothing there (the rule re-read of 2026-11-11, `:757`)
            behind = stable is not None and newest_tag is not None and key(stable) < key(newest_tag)
            result.fail("versions", said, pending=latest == f"v{newest_tag}" and behind)

    guarded("versions", versions)
    if not crate:
        result.lines.append("(the rules after `versions` need crates.io's answer)")
        return result
    stable = crate["crate"]["max_stable_version"]
    served = [v["num"] for v in crate.get("versions", [])]

    def pages():
        releases.extend(r for r in source.releases() if not r.get("draft"))
        tags = {f"v{v}" for v in served}
        held = {r["tag_name"]: r for r in releases}
        missing = sorted((v for v in served if f"v{v}" not in held), key=key, reverse=True)
        known_tags = set(source.tags())
        tolerated = []
        for version in missing:
            if version in UNTAGGED and f"v{version}" not in known_tags:
                tolerated.append(version)
                continue
            how = "the tag exists" if f"v{version}" in known_tags else "no tag either"
            result.fail("pages", f"crates.io serves {version} and no Release page names v{version} ({how})")
        for version in sorted(UNTAGGED, key=key, reverse=True):
            if version in served and (f"v{version}" in known_tags or f"v{version}" in held):
                result.fail("pages", f"UNTAGGED names {version}, which now has a tag or a page: drop it")
        missing = [v for v in missing if v not in tolerated]
        if tolerated:
            result.lines.append("(pages tolerated by name, `UNTAGGED`: "
                                + "; ".join(f"{v}: {UNTAGGED[v]}" for v in tolerated) + ")")
        for tag, release in sorted(held.items()):
            if tag not in tags:
                result.fail("pages", f"the Release page {tag} names a version crates.io does not serve")
            elif bool(release.get("prerelease")) != is_prerelease(tag[1:]):
                want = "marked prerelease" if is_prerelease(tag[1:]) else "not marked prerelease"
                result.fail("pages", f"the Release page {tag} must be {want}")
        if not missing and all(t in tags and bool(r.get("prerelease")) == is_prerelease(t[1:]) for t, r in held.items()) \
                and not any(line.startswith("FAIL pages:") for line in result.lines):
            extra = f" ({len(tolerated)} untagged, tolerated by name)" if tolerated else ""
            result.ok("pages", f"{len(served)} versions served, each with its page, prereleases marked{extra}")

    guarded("pages", pages)

    def docs():
        status = source.docsrs_status(stable)
        if status is None:
            # docs.rs answers 404 for a release still in its build queue (no-mistakes 0.109.42,
            # read 2026-11-11): time heals it
            return result.fail("docs.rs", f"no build of {stable} yet (docs.rs has no release: queued)", pending=True)
        if status.get("version") != stable:
            return result.fail("docs.rs", f"docs.rs answered for another version: {json.dumps(status)}")
        if not status.get("doc_status"):
            # `doc_status: false` is a build in progress or a build that failed; the builds page
            # says which (its newest entry `build-in-progress`, or a build titled `... failed`)
            state = docsrs_build_state(source.docsrs_builds(stable))
            if state in ("in progress", "none recorded"):
                return result.fail("docs.rs", f"the build of {stable} is not finished ({state})", pending=True)
            return result.fail("docs.rs", f"the build of {stable} did not succeed: {state}")
        manifest = source.tree(f"v{stable}", "Cargo.toml")
        if not asks_every_feature(manifest):
            # a version whose manifest did not ask for every feature shows the default modules
            # alone, forever (0.8.6 and every tag before 0.8.7): not judged, said by name (T4)
            return result.ok("docs.rs", f"{stable} built; not judged: {stable}'s manifest does not ask docs.rs for every feature")
        lib = source.tree(f"v{stable}", "src/lib.rs")
        if lib is None:
            return result.fail("docs.rs", f"no src/lib.rs at v{stable} in this checkout")
        wanted = re.findall(r"^pub mod (\w+);", lib, re.M)
        page = source.docsrs_index(stable) or ""
        shown = set(re.findall(r'class="mod"[^>]*href="(\w+)/index\.html"', page))
        lacking = [m for m in wanted if m not in shown]
        if lacking:
            result.fail("docs.rs", f"{stable}'s page shows {len(wanted) - len(lacking)} of the {len(wanted)} public modules; "
                                   f"absent: {', '.join(lacking)} (Cargo.toml's `[package.metadata.docs.rs]`)")
        else:
            result.ok("docs.rs", f"{stable} built, every one of the {len(wanted)} public modules shown")

    guarded("docs.rs", docs)

    def readme():
        if key(stable) < key(readme_from):
            return result.ok("readme", f"not judged: {stable} is older than {readme_from}, the rule's first version")
        rendered = source.crate_readme(stable)
        if rendered is None:
            return result.fail("readme", f"crates.io renders no README for {stable}", pending=True)
        head = readme_before_examples(rendered)
        if head is None:
            return result.fail("readme", f"the README of {stable} has no `Examples` heading")
        # a version or a tag by its name (`0.8.7`, `v0.8.7`, `bsv-rs v0.8.7`: the rule read's
        # `:761`, whose lookbehind let a `v` through), a two-part requirement, a pin
        found = re.findall(r"(?<![\d.])v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?", head)
        found += re.findall(r'"=\s*\d|version\s*=\s*"|bsv-rs\s*=\s*["{]|bsv-rs@\S', head)
        if found:
            result.fail("readme", f"the README of {stable} names a version before `Examples`: {', '.join(dict.fromkeys(found))}")
        else:
            result.ok("readme", f"the README of {stable} names no version before `Examples`")

    guarded("readme", readme)

    def security():
        lacking = [ref for ref in ("main", "beta") if not source.security_md(ref)]
        if lacking:
            result.fail("security", f"no SECURITY.md on {', '.join(lacking)}")
        else:
            result.ok("security", "SECURITY.md on main and on beta")

    guarded("security", security)

    def about():
        manifest_text = source.tree(f"v{stable}", "Cargo.toml")
        if manifest_text is None:
            return result.fail("about", f"no Cargo.toml at v{stable} in this checkout")
        package = tomllib.loads(manifest_text)["package"]
        repo = source.repo()
        link_field = "documentation" if package.get("documentation") else "homepage"
        wrong = []
        if repo.get("description") != package.get("description"):
            wrong.append(f"description {json.dumps(repo.get('description'))} is not the manifest's {json.dumps(package.get('description'))}")
        if repo.get("homepage") != package.get(link_field):
            wrong.append(f"homepage {repo.get('homepage')} is not the manifest's {link_field} {package.get(link_field)}")
        if wrong:
            result.fail("about", f"the repository's (v{stable}'s manifest): " + "; ".join(wrong))
        else:
            result.ok("about", f"description and homepage are v{stable}'s manifest's ({link_field})")

    guarded("about", about)

    def notices():
        advisories.extend(source.advisories())
        missing = {}
        for release in releases:
            version = release["tag_name"][1:]
            if not VERSION.fullmatch(version):
                continue
            fixes, affected = touching(version, advisories)
            body = release.get("body") or ""
            for advisory in affected:
                if advisory["ghsa_id"] not in body:
                    missing.setdefault(release["tag_name"], []).append(advisory["ghsa_id"])
            # the page of the version that fixes an advisory names it under Fixes: that page
            # was made before the advisory was public (step 23 (f)), so it is the page the
            # sitting must edit (the rule read's `:798-814`)
            for advisory in fixes:
                if not re.search(rf"^- Fixes \S*{re.escape(advisory['ghsa_id'])}", body, re.M):
                    missing.setdefault(release["tag_name"], []).append(f"{advisory['ghsa_id']} under Fixes")
        if missing:
            pages = sorted(missing, key=lambda t: key(t[1:]), reverse=True)
            listed = "; ".join(f"{t} ({', '.join(sorted(missing[t]))})" for t in pages)
            result.fail("notices", f"{len(pages)} page(s) inside a published advisory's range, or fixing one, do not name it "
                                   f"(`front_pages.py notes <tag>` prints the lines): {listed}")
        else:
            result.ok("notices", f"every page inside a published advisory's range, and every page fixing one, names it ({len(advisories)} published)")

    guarded("notices", notices)
    return result


# ---------------------------------------------------------------- the notices of older pages

NOTICE_OPEN = "<!-- front_pages.py notices: advisories published after this page was made -->"
NOTICE_CLOSE = "<!-- /front_pages.py notices -->"
NOTICE_HEAD = "Advisories published after this page was made (the notes below are as they were first written):"


def split_notice(body):
    """(the block `notices` wrote, or None; the rest of the body). The block is the body's
    opening alone, from `NOTICE_OPEN` to `NOTICE_CLOSE` and the blank line after it."""
    if body.startswith(NOTICE_OPEN + "\n"):
        end = body.find("\n" + NOTICE_CLOSE + "\n")
        if end != -1:
            cut = end + len(NOTICE_CLOSE) + 2
            if body[cut:cut + 1] == "\n":
                cut += 1
            return body[:cut], body[cut:]
    return None, body


def missing_notices(version, advisories, rest):
    """The lines `check`'s `notices` rule asks of the version's page that `rest` lacks: the
    notice of each advisory whose range holds the version, the Fixes line of each it fixes."""
    fixes, affected = touching(version, advisories)
    lines = [f"> Affected by a published advisory: {advisory_label(a)}, {patched_text(a, version)}."
             for a in affected if a["ghsa_id"] not in rest]
    fixed = [f"- Fixes {advisory_label(a)}: {' '.join(str(a.get('summary')).split())}."
             for a in fixes if not re.search(rf"^- Fixes \S*{re.escape(a['ghsa_id'])}", rest, re.M)]
    return lines, fixed


def with_notices(version, advisories, body):
    """The page's body with the block of its missing lines at the top, the rest unchanged (a
    block already there rewritten from the advisories given; no block when nothing lacks)."""
    _, rest = split_notice(body)
    affected, fixed = missing_notices(version, advisories, rest)
    if not (affected or fixed):
        return rest
    block = [NOTICE_OPEN, NOTICE_HEAD, ""] + affected + ([""] if affected and fixed else []) + fixed + [NOTICE_CLOSE]
    return "\n".join(block) + "\n\n" + rest


def write_notices(source, apply=False, only=None, out=print):
    """`notices`: the exit code (0 dry or every page read back as written, 1 otherwise)."""
    advisories = again(source.advisories)
    latest = source.latest_release()
    failed = changed = 0
    for release in source.releases():
        tag = release["tag_name"]
        if release.get("draft") or not tag.startswith("v") or not VERSION.fullmatch(tag[1:]):
            continue
        if only is not None and tag != only:
            continue
        body = release.get("body") or ""
        new = with_notices(tag[1:], advisories, body)
        if new == body:
            continue
        changed += 1
        block, rest = split_notice(new)
        shown = [line for line in (block or "").splitlines() if line and line not in (NOTICE_OPEN, NOTICE_HEAD, NOTICE_CLOSE)]
        out(f"{'WRITE' if apply else 'WOULD WRITE'} {tag}: {len(shown)} line(s)" + ("" if block else " (the old block removed)"))
        for line in shown:
            out(f"    {line}")
        if len(new) > BODY_LIMIT:
            out(f"FAIL {tag}: the body would be {len(new)} characters, above {BODY_LIMIT}")
            failed += 1
            continue
        if not apply:
            continue
        source.edit_release(tag, new, make_latest=tag == latest)
        back = source.release(tag)
        wrong = []
        back_block, back_rest = split_notice(back.get("body") or "")
        if back_rest != split_notice(body)[1]:
            wrong.append("the rest of the body is not byte-equal to what it was")
        if back_block != block:
            wrong.append("the block is not what was written")
        for flag in ("prerelease", "draft"):
            if bool(back.get(flag)) != bool(release.get(flag)):
                wrong.append(f"its {flag} flag moved")
        if source.latest_release() != latest:
            wrong.append(f"the Latest page moved from {latest}")
        if wrong:
            out(f"FAIL {tag}: read back: {'; '.join(wrong)}")
            failed += 1
        else:
            out(f"READ BACK {tag}: the block as written, the rest of the body byte-equal")
    word = "written" if apply else "to write (dry: nothing written; --apply writes)"
    out(f"{'FAIL' if failed else 'PASS'}: {changed} page(s) {word}, {failed} failure(s)")
    return 1 if failed else 0


# ---------------------------------------------------------------- main


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--offline", type=cli_paths.output_text,
                        help="a folder of saved answers instead of the network (`notices --apply` writes there)")
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("notes")
    one.add_argument("tag")
    one.add_argument("--run", help="the tag's release run id, read for the measured block")
    one.add_argument("--hand", help="a dry run's hand-written notes, in place of the tag's docs/releases/<X.Y.Z>.md "
                                    "(for a page whose notes landed after its tag)")
    two = commands.add_parser("flags")
    two.add_argument("tag")
    three = commands.add_parser("check")
    three.add_argument("--readme-from", default=README_FROM)
    three.add_argument("--wait", type=int, default=0, help="seconds to poll while only pending rules fail")
    four = commands.add_parser("notices")
    four.add_argument("--tag", help="one page alone")
    four.add_argument("--apply", action="store_true", help="write the pages (dry without it)")
    for sub in (one, two, three, four):
        sub.add_argument("--offline", dest="offline_sub", type=cli_paths.output_text)
    args = parser.parse_args(argv)
    root = getattr(args, "offline_sub", None) or args.offline
    source = Offline(root) if root else Live()
    try:
        if args.command == "notes":
            hand = Path(args.hand).read_text() if args.hand else None
            sys.stdout.write(notes(source, args.tag, args.run, hand))
            return 0
        if args.command == "notices":
            return write_notices(source, apply=args.apply, only=args.tag)
        if args.command == "flags":
            print(flags(source, args.tag))
            return 0
        deadline = time.monotonic() + args.wait
        while True:
            result = check(source, args.readme_from)
            if not result.failed or result.pending < result.failed or time.monotonic() >= deadline:
                break
            print(f"waiting: {result.failed} rule line(s) pending", file=sys.stderr)
            time.sleep(min(120, max(1, deadline - time.monotonic())))
        print("\n".join(result.lines))
        if result.failed and result.pending == result.failed and args.wait > 0:
            # a release that published is not red for the clock (the captain's ruling R11):
            # only failures time heals are left after the wait; a dispatch looks again later
            named = [line for line in result.lines if line.startswith("FAIL ")]
            for line in named:
                print(f"::warning::{line}")
            print(f"PASS: 0 failure(s) after {args.wait}s; {len(named)} pending, left to a dispatch of front-pages.yml")
            return 0
        print(f"{'FAIL' if result.failed else 'PASS'}: {result.failed} failure(s)")
        return 1 if result.failed else 0
    except Stop as stop:
        print(f"front_pages: {stop}", file=sys.stderr)
        return 2
    except Unavailable as error:
        # `flags` with crates.io unreadable twice: one line, never a traceback (#909); exit 1
        # stops the page job's step on its own line, before a page is made with no mark
        print(f"front_pages: could not read: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
