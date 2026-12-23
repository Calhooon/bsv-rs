#!/usr/bin/env python3
"""The node oracle's judge (#97): a pull request's raw sibling output judged from the line's files.

The line is `main`, the one line since the 0.9.0 release (`MAIN`; no witness is read). A pull
request into the line is owed a check.
Stage R (a workflow on the pull request's head, no secret) runs the line's `sibling_harness.py raw`
on the head's tree, from its `judge/` checkout of the line, and uploads what it wrote as the artifact
`sibling-raw`; the head's own copy of this folder is never executed. GitHub runs the workflow file
of the event's ref, so a pull request that edits `sibling-run.yml` runs its own stage R: a class J
head, judged by the same rules, its artifact what that file writes, and never posted a success:
where every entry agrees the failure is titled `JUDGE CHANGE (stage R ran this head's own file)`.
Stage J (a workflow on the default branch,
started by the end of stage R) checks out the line, runs `judge` there with no key, and hands four
one-line outputs to `report`, the one job that holds the App's token and posts the check run
`sibling-judge`. Nothing the pull request carries decides the verdict: the judging files, the
pin and the rules are the line's, the head's PIN and column are read as git blobs, and the corpora
are staged by this script from the public sibling at the pin. tests/sibling/CLAUDE.md, "The
judge", is the manual. The script reads the line itself and refuses to judge from a checkout that is
not the line's tip (a `NOT JUDGED` failure, never a success and never silence).

  judge   read the run, the git objects and the artifact; write `post`, `conclusion`, `title`
          and `text` (base64), and the `run` and `attempt` judged, to the output file. Holds no key. `--dry-run` judges a local
          artifact zip or raw tree against local git objects and a local sibling and prints
          the check it would post, calling no GitHub write.
  report  resolve the run again (no wait), repeat the identity check on the run judged, and
          create the check run once, already completed. Never opens the artifact. Handed the run
          and attempt `judge` judged (`JUDGED_RUN`, `JUDGED_ATTEMPT`), it posts that verdict only
          when its own resolution names the same run and attempt.
  owed    whether a check is owed for a run, with no key: `owed=yes` or `owed=no` to the output
          file, `no` exactly where `report` would post nothing, `yes` when a read fails.
  sweep   for every open pull request owed a check (into the line): its head, its newest stage R run, whether a
          verdict of the App stands on it (a `NOT JUDGED` failure is none), or a judge of it is
          running, and the act for each gap; then what the judge's soundness rests on, read by GETs:
          main's merge queue ruleset verified field by field (active; on main by an exact form,
          no pattern: an include of `refs/heads/main`, `~ALL`, or `~DEFAULT_BRANCH` with the
          repository's default branch read as main, and no exclude; the queue's rebase or squash method
          and all-green grouping; the classic protection's checks with their app ids; no bypass
          actor; a difference is a refusal naming the field, and the exit status 1), the classic
          flag `strict` reported and no longer asked; then the key's environment, read back.
          `--record <file>` writes the repository, ruleset and protection answers read (a fixture).

A pull request's head that does not hold the line's tip (every event but `merge_group`) is judged on
its own change: every comparison is made against its one merge base with the tip, its copy of
stage R's file must be the tip's, and it is judged so only while one GET with the judge's own token
reads main's merge queue rule active (`queue_guard`); otherwise, or with no single merge base, it is
refused as behind the line. Its verdict says so and is no verdict on the tip: the queue judges the
group built on the tip again before anything lands.

A group of `main`'s merge queue (event `merge_group`) is judged as a pull request is: its stage R
run is the run of the group's head, the pull request is the one its branch names (read by its
number, open, into the line, from this repository), and every rule is the pull request's, each
comparison made against the group's base for that pull request (the commit under its own commits
in the group, or under the one commit a squash makes of them: the line's tip, or the head of the group queued ahead of it), which must hold the
line's tip; the check is posted on the group's head.

One verdict per head: a judgement of a stage R run judges the newest stage R run of the same
head (`resolve`), so a run nobody will judge (one a `GITHUB_TOKEN` dispatch started, which raises
no `workflow_run`) never silences the run that would be, and the identity is read on the run
judged, never on the run that called.
  members the artifact's allowlist of member names, one a line (what stage R uploads).
  pack    zip a raw tree's allowlisted files, as stage R's upload would.

Exit status: 0 whenever a verdict was reached and written or posted, whatever the verdict, or
nothing was posted on purpose; 1 when `report` could not report, when `sweep` could not read or
refused main's merge queue ruleset (`merge queue of main: REFUSED: ...`), or a usage error.
"""

import argparse
import base64
from datetime import datetime, timezone
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

HERE = Path(__file__).resolve().parent


def _load_harness():
    """sibling_harness.py, by its file path beside this script: `.github/scripts` is never put
    on `sys.path` (under `python3 -I` a module beside the script is not found, and a path entry
    would let any file of that folder shadow a standard module)."""
    spec = importlib.util.spec_from_file_location("sibling_harness", HERE / "sibling_harness.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sh = _load_harness()

RUN_WORKFLOW = ".github/workflows/sibling-run.yml"
JUDGE_WORKFLOW = ".github/workflows/sibling-judge.yml"
CHECK_NAME = "sibling-judge"
ARTIFACT_NAME = "sibling-raw"
# The line (#97, #1357): `main`, the one line since the 0.9.0 release
MAIN = "main"
EVENTS = ("pull_request", "workflow_dispatch", "merge_group")
# a group of a merge queue (a stage R run of event `merge_group`): its branch, as the run names it
# (`head_branch`, with or without `refs/heads/`), names the queue's base and the pull request the
# group was built for; the group's head is the run's head
QUEUE_BRANCH = re.compile(r"(?:refs/heads/)?gh-readonly-queue/(?P<base>[A-Za-z0-9._/-]+)/pr-(?P<number>[1-9][0-9]{0,9})-[0-9a-f]{40}")
# the most commits of one pull request a group's walk reads (GitHub lists at most 250 a pull request)
GROUP_COMMITS = 10000
SIBLING_REPOSITORY = "Calhooon/bsv-script-lean"
SIBLING_URL = f"https://github.com/{SIBLING_REPOSITORY}.git"
PIN_PATH = "tests/sibling/PIN"
COLUMN_PATH = "tests/sibling/column.json"
REGULAR = "100644"
ABSENT = "000000"
PIN_TEXT = re.compile(rb"[0-9a-f]{40}\n")
SHA = re.compile(r"[0-9a-f]{40}")
ARTIFACT_LIMIT = 64 << 20
MEMBER_LIMIT = 16 << 20
TEXT_LIMIT = 60000
LINE_LIMIT = 500
WHERE = "the artifact"

# the words a successful check's title opens with: GREEN, alone for a head that holds the line's
# tip; `JUDGE CHANGE: <paths>`; and, for a head behind the line, each followed by what was judged
GREEN = "GREEN"
JUDGE_CHANGE = "JUDGE CHANGE"
BEHIND_TITLE = " on its own change over "


def is_success_title(title):
    """Whether a title is one a success is posted under (`report` posts any other a failure)."""
    return (title == GREEN or title.startswith(f"{JUDGE_CHANGE}: ")
            or any(title.startswith(word + BEHIND_TITLE) for word in (GREEN, JUDGE_CHANGE)))


# the three words a failed check's title opens with
RED = "RED"
REFUSED = "REFUSED"
NOT_JUDGED = "NOT JUDGED"
# the title of a head that changes stage R's own file: GitHub ran that file, so its artifact is what
# the file wrote, and the judge posts no success on it (#97, the judge change); a repository
# administrator lifts the context for its one merge
OWN_STAGE_R = "JUDGE CHANGE (stage R ran this head's own file)"

# the classes of a changed path, the earliest match deciding (tests/sibling/CLAUDE.md)
JUDGE_FILES = (RUN_WORKFLOW, JUDGE_WORKFLOW, "tests/arch_ci_sibling_judge_97.rs")
NAMED_CRATE = (
    ".github/workflows/ci.yml",
    "tests/arch_ci_pr_runs_the_required_set.rs",
)
# the folders whose Markdown files, directly under them, are words (class N) as the documents they
# were lines of are: a changelog entry between releases (changelog_fragments.py), a line of
# CHANGELOG.md until it became a file; a row of a test, a file each until the rows were deleted (a
# head that still holds one is read as before). So each rides with the pin or the judge. No build reads one:
# tests/arch_ci_sibling_judge_97.rs refuses an include of either folder under src/ or in build.rs.
WORD_FOLDERS = ("changelog.d/", "tests/rows/")


def class_of(path):
    """P the pin, W the column, N words no verdict reads, J the judge, C the crate."""
    if path == PIN_PATH:
        return "P"
    if path == COLUMN_PATH:
        return "W"
    if path == "CHANGELOG.md" or path.startswith("docs/") or path.rsplit("/", 1)[-1] == "CLAUDE.md":
        return "N"
    # words that are a file each: Markdown directly under a folder of WORD_FOLDERS
    if path.endswith(".md") and any(
            path.startswith(folder) and path.count("/") == folder.count("/") for folder in WORD_FOLDERS):
        return "N"
    if path in JUDGE_FILES:
        return "J"
    if path.startswith(".github/scripts/") and any("sibling_" in part for part in path.split("/")[2:]):
        return "J"
    if path.startswith("tests/sibling/"):
        return "J"
    return "C"


def members(corpora=sh.ALL):
    """The artifact's members: (required, optional), built from the judge's own corpus list."""
    required = [sh.STAMP, sh.RUN_INFO, "bsv-rs/manifest.json"]
    for name in corpora:
        required += [f"{name}.log", f"{sh.WORDS_DIR}/{name}.jsonl"]
    optional = ["summary.txt"] + [f"bsv-rs/{name}.jsonl" for name in corpora]
    return required, optional


class GitHubError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


# how long one `gh api` call, one artifact download and one git command may take (#958). A call
# that passes its figure is the named error of its class, so a hung call ends the judgement with
# its line where it once spent the job's ten minutes. The longest wait (`WAIT_SECONDS`, by the
# clock) and the two reads around it stay within 360 seconds of the judge job's 600.
GH_SECONDS = 30
DOWNLOAD_SECONDS = 120
GIT_SECONDS = 120


class GitHub:
    """GitHub, behind `gh api` (the tests replace this class). Reads the token from the
    environment `gh` reads; this script names none."""

    def _gh(self, path, args, data=None, timeout=GH_SECONDS):
        """One `gh api` call of `path`, bounded: a call that does not answer within `timeout`
        seconds, or a `gh` that cannot be run, is a `GitHubError` naming the path (status 0)."""
        try:
            done = subprocess.run(["gh", "api", *args], input=data, capture_output=True, check=False, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            raise GitHubError(0, f"gh api {path} did not answer within {timeout} s") from error
        except OSError as error:
            raise GitHubError(0, f"gh api {path} could not be run ({type(error).__name__})") from error
        if done.returncode != 0:
            found = re.search(rb"HTTP (\d{3})", done.stderr)
            status = int(found.group(1)) if found else 0
            raise GitHubError(status, f"gh api {path} exited {done.returncode} (HTTP {status or 'unknown'})")
        return done.stdout

    def get(self, path):
        try:
            return json.loads(self._gh(path, ["-H", "Accept: application/vnd.github+json", path]))
        except ValueError as error:
            raise GitHubError(0, f"gh api {path}: not JSON") from error

    def download(self, path, dest):
        """An artifact's zip (the endpoint answers 302 to a storage host: `gh` follows it)."""
        Path(dest).write_bytes(self._gh(path, [path], timeout=DOWNLOAD_SECONDS))
        return Path(dest)

    def post(self, path, body):
        try:
            return json.loads(self._gh(path, ["-X", "POST", path, "--input", "-"], json.dumps(body).encode()) or b"{}")
        except ValueError as error:
            raise GitHubError(0, f"gh api {path}: not JSON") from error


def tip_of(gh, repository, branch):
    """The commit at the tip of a branch, as GitHub answers it, or the read's error."""
    answer = gh.get(f"repos/{repository}/branches/{branch}")
    sha = (answer.get("commit") or {}).get("sha") if isinstance(answer, dict) else None
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise GitHubError(0, f"the tip of {branch} does not read as a commit")
    return sha


def is_owed(line, pr):
    """Whether a pull request is owed a check: its base is the line. The caller has read the pull
    request as open, from this repository, with the run's head."""
    return (pr.get("base") or {}).get("ref") == line




class Git:
    """The judge's git objects: the line's checkout, the head fetched by sha, no checkout of it."""

    def __init__(self, directory):
        self.directory = str(directory)

    def run(self, *args, ok=(0,)):
        """One git command, bounded; a status outside `ok` is a `Stop` (`ok=None` takes any)."""
        try:
            done = subprocess.run(["git", "-C", self.directory, *args], capture_output=True, check=False,
                                  timeout=GIT_SECONDS)
        except subprocess.TimeoutExpired as error:
            raise sh.Stop(f"git {args[0]} did not end within {GIT_SECONDS} s") from error
        if ok is not None and done.returncode not in ok:
            raise sh.Stop(f"git {args[0]} exited {done.returncode}")
        return done

    def has(self, sha):
        return self.run("cat-file", "-e", f"{sha}^{{commit}}", ok=(0, 1, 128)).returncode == 0

    def ensure(self, sha):
        if not self.has(sha):
            self.run("fetch", "--no-tags", "--quiet", "origin", sha)
        if not self.has(sha):
            raise sh.Stop(f"commit {sha} is not in the judge's objects after a fetch")

    def rev_parse(self, ref):
        return self.run("rev-parse", "--verify", f"{ref}^{{commit}}").stdout.decode().strip()

    def entry(self, sha, path):
        """(mode, object) of a path at a commit, or None."""
        out = self.run("ls-tree", "-z", sha, "--", path).stdout
        for record in out.split(b"\0"):
            if not record:
                continue
            head, _, name = record.partition(b"\t")
            if name.decode(errors="replace") == path:
                mode, _, obj = head.decode().split(" ")
                return mode, obj
        return None

    def blob(self, obj):
        return self.run("cat-file", "blob", obj).stdout

    def merge_bases(self, one, other):
        """Every best common ancestor of two commits (`git merge-base --all`); none is an empty list."""
        return self.run("merge-base", "--all", one, other, ok=(0, 1)).stdout.decode().split()

    def is_ancestor(self, older, newer):
        return self.run("merge-base", "--is-ancestor", older, newer, ok=(0, 1)).returncode == 0

    def count(self, revisions):
        return int(self.run("rev-list", "--count", revisions).stdout.decode().strip())

    def changes(self, base, head):
        """Every path the head changes against the base: (old mode, new mode, path), renames
        off (a rename is its old name deleted and its new name added)."""
        out = self.run("diff", "--raw", "-z", "--no-renames", "--no-abbrev", base, head).stdout
        parts = out.split(b"\0")
        found = []
        at = 0
        while at < len(parts) - 1:
            meta = parts[at].decode()
            if not meta.startswith(":"):
                at += 1
                continue
            old, new = meta[1:].split(" ")[:2]
            found.append((old, new, parts[at + 1].decode(errors="surrogateescape")))
            at += 2
        return found



class Verdict(Exception):
    """A check to post: its opening word, its title's reason, the judge's own lines, the
    lines quoted from the artifact or the head, and the act that re-judges it."""

    def __init__(self, word, reason, own=(), quoted=(), act=None, post="yes"):
        super().__init__(reason)
        self.word, self.reason, self.own, self.quoted = word, reason, list(own), list(quoted)
        self.act, self.post = act, post


class Silent(Exception):
    """No check at all: a line in the job's log, in the judge's own words."""


class Check:
    """What `judge` writes. The conclusion is `failure` until `passed`, after the last rule."""

    def __init__(self):
        self.post = "yes"
        self.conclusion = "failure"
        self.title = f"{NOT_JUDGED}: the judge did not reach a verdict"
        self.text = ""
        # the stage R run and attempt this judgement judged, once `resolve` named them (#958)
        self.run = self.attempt = None

    def passed(self):
        self.conclusion = "success"


def clean(text, limit=None):
    """Backticks and control bytes replaced, so no line can close a fence or open a command."""
    out = "".join(
        "'" if c == "`" else ("?" if (ord(c) < 0x20 or 0x7F <= ord(c) < 0xA0 or c in "  ") else c)
        for c in str(text)
    )
    if limit is not None and len(out.encode()) > limit:
        out = out.encode()[:limit].decode(errors="ignore")
    return out


def bounded(own, quoted, act):
    """The check's text: the judge's own lines, then the quoted ones inside one fenced block
    (500 bytes a line, the whole within 60,000 characters, the count of lines cut under it),
    then the act."""
    head = "\n".join(clean(line) for line in own)
    tail = ""
    if act:
        # each of the act's own lines cleaned apart, so its line breaks stay line breaks and the
        # command is not folded into the comment above it
        tail = "\n\nTo re-judge:\n\n```sh\n" + "\n".join(clean(line) for line in str(act).split("\n")) + "\n```\n"
    budget = TEXT_LIMIT - len(head) - len(tail) - 200
    body, cut = [], 0
    used = 0
    for line in quoted:
        text = clean(line)
        short = clean(text, LINE_LIMIT)
        if short != text:
            cut += 1
        if used + len(short) + 1 > budget:
            cut += 1
            continue
        body.append(short)
        used += len(short) + 1
    out = head
    if body or cut:
        out += "\n\n```text\n" + "\n".join(body) + "\n```\n"
        if cut:
            out += f"{cut} lines cut (500 bytes a line, {TEXT_LIMIT} characters in all).\n"
    out += tail
    return out[:TEXT_LIMIT]


def json_blob(data, what, word=REFUSED):
    try:
        return json.loads(data)
    except (ValueError, RecursionError, TypeError) as error:
        raise Verdict(word, f"{what} is not JSON", [f"{what}: {type(error).__name__}"]) from error


class Facts:
    """The sibling's corpora staged by the judge at one pin: data, nothing executed."""

    def __init__(self, sibling_dir, pin, temp):
        scratch = Path(temp) / f"stage-{pin}"
        sh.stage(sibling_dir, pin, sh.ALL, scratch)
        withheld = sh.drop_withheld(scratch, sh.ALL)
        self.pin = pin
        self.rules_pin = sh.rules_pin(scratch / "harness")
        self.withheld = {name: count for name, count in withheld.items() if count}
        self.corpora = {}
        self.lines = {}
        for name in sh.ALL:
            path = sh.corpus_file(scratch, name)
            self.corpora[name] = {"corpus_sha256": sh.sha256_file(path), "withheld": self.withheld.get(name, 0)}
            entries = {}
            for line in sh.lines_of(path.read_text()):
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if isinstance(row, dict) and isinstance(row.get("id"), str):
                    entries[row["id"]] = line
            self.lines[name] = entries

    def as_run(self):
        return {"sibling": self.pin, "rules_pin": self.rules_pin, "withheld": self.withheld, "corpora": self.corpora}


def fetch_sibling(directory, url, pins):
    """The public sibling's commits by sha, into a repository of the judge's own."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    git = Git(directory)
    if not (directory / ".git").exists() and not (directory / "HEAD").exists():
        git.run("init", "--quiet")
    for pin in pins:
        if not git.has(pin):
            done = git.run("fetch", "--no-tags", "--quiet", "--depth", "1", url, pin, ok=(0, 1, 128))
            if done.returncode != 0 or not git.has(pin):
                raise Verdict(NOT_JUDGED, "the sibling's commit at the pin could not be fetched", [f"pin {pin}"])
    return directory


def read_artifact(data):
    """The artifact's files by name, read in memory by the allowlist; a refusal otherwise."""
    if len(data) > ARTIFACT_LIMIT:
        raise sh.Stop(f"the artifact is {len(data)} bytes, over {ARTIFACT_LIMIT}")
    required, optional = members()
    allowed = set(required) | set(optional)
    dirs = {name.rsplit("/", 1)[0] + "/" for name in allowed if "/" in name}
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except (zipfile.BadZipFile, ValueError, OSError) as error:
        raise sh.Stop(f"the artifact is not a zip ({type(error).__name__})") from error
    seen, files, total = set(), {}, 0
    for info in infos:
        name = info.filename
        if name in seen:
            raise sh.Stop("a member is repeated")
        seen.add(name)
        if name.startswith("/") or ".." in name.split("/") or "\\" in name:
            raise sh.Stop("a member's name leaves the artifact")
        kind = (info.external_attr >> 16) & 0o170000
        if kind == 0o120000:
            raise sh.Stop("a member is a symlink")
        if name in dirs and info.file_size == 0:
            continue
        if name not in allowed:
            raise sh.Stop("a member is not on the allowlist")
        if info.file_size > MEMBER_LIMIT or info.compress_size > MEMBER_LIMIT:
            raise sh.Stop(f"a member is declared at {info.file_size} bytes, over {MEMBER_LIMIT}")
        total += info.file_size
        if total > ARTIFACT_LIMIT:
            raise sh.Stop(f"the members are declared at more than {ARTIFACT_LIMIT} bytes")
    for info in infos:
        if info.filename in dirs and info.file_size == 0:
            continue
        try:
            with archive.open(info) as member:
                body = member.read(MEMBER_LIMIT + 1)
        except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError) as error:
            raise sh.Stop(f"a member does not read ({type(error).__name__})") from error
        if len(body) > MEMBER_LIMIT or len(body) != info.file_size:
            raise sh.Stop("a member's bytes are not its declared size")
        files[info.filename] = body
    for name in required:
        if name not in files:
            raise sh.Stop(f"the required member {name} is absent")
    return files


def pack(out, dest):
    """A raw tree's allowlisted files, zipped as stage R's upload would hold them."""
    required, optional = members()
    out = Path(out)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in required + optional:
            path = out / name
            if path.is_file() and not path.is_symlink():
                archive.write(path, name)
            elif name in required:
                raise sh.Stop(f"{path}: a required member is absent")
    data = buffer.getvalue()
    if dest is not None:
        Path(dest).write_bytes(data)
    return data


class Judgment:
    """One judgment of one stage R run; the rules in order, the shape of the change first."""

    def __init__(self, gh, git, temp, sibling_url, repository=None, repository_id=None, dry=False, line=MAIN):
        self.gh, self.git, self.temp, self.sibling_url = gh, git, Path(temp), sibling_url
        self.repository, self.repository_id, self.dry = repository, repository_id, dry
        # the line the judgment reads: `identity()`'s, `main`
        self.line = line
        self.head = self.beta = self.trampoline = self.pin = None
        self.run = self.pr = None
        self.run_id = self.attempt = None
        self.artifact = None
        self.event = None
        # a merge group's base for its pull request (`group_base`), set by `read_head`; None for a
        # pull request's head, whose changes are read against the line's tip
        self.group_base = None
        # a pull request's head behind the line's tip: its one merge base with the tip and the count
        # of the tip's commits it lacks (`read_head`); None for a head that holds the tip
        self.merge_base = self.behind = None
        self.judge_paths = []

    @property
    def base(self):
        """The commit the head's changes, pin and column are compared with: the line's tip for a
        pull request's head that holds it, its merge base with the tip for one behind it, the
        group's base for its pull request for a merge group's."""
        return self.group_base or self.merge_base or self.beta

    @property
    def against(self):
        """The name of `base` in the judge's words."""
        if self.group_base:
            return "the group's base"
        return f"the merge base with {self.line}" if self.merge_base else self.line

    def behind_words(self):
        """What a judgement of a head behind the line judged, in the words of its verdict."""
        return f"on its own change over {self.merge_base}, {self.behind} commits behind {self.line}"

    # -- the run and the pull request ------------------------------------------------------
    def identity(self, run_id):
        """The run is stage R of this repository on an open pull request owed a check, or no check."""
        return identity(self.gh, self.repository, self.repository_id, run_id)

    def artifact_files(self, args):
        """The artifact of the attempt judged, read in memory (`_artifact_files`)."""
        return _artifact_files(self, args)

    def header(self):
        artifact = self.artifact or {}
        group = [f"merge group of pull request #{(self.pr or {}).get('number')}, its base {self.group_base}"] if self.group_base else []
        return [
            f"head {self.head or 'not read'}",
            *group,
            f"{self.line} {self.beta or 'not read'}",
            f"trampoline (main) {self.trampoline or 'not read'}",
            f"stage R run {self.run_id or 'not read'} attempt {self.attempt or 'not read'}",
            f"artifact {artifact.get('id', 'not read')} digest {artifact.get('digest', 'not read')}",
            f"pin {self.pin or 'not read'}",
            *([f"Judged {self.behind_words()}: the head does not hold {self.line}'s tip {self.beta}, so this is no "
               f"verdict on {self.line}'s tip; the merge queue judges the group built on {self.line}'s tip again "
               "before it lands."] if self.merge_base else []),
            "",
        ]

    # -- the line's tip ----------------------------------------------------------------------
    def lines(self, workflow_sha):
        self.beta = self.git.rev_parse("HEAD")
        self.trampoline = workflow_sha
        if self.dry:
            return
        # the self-check (#97): the checkout the judge runs from is the line's tip, or no verdict (a
        # Judgment built with no GitHub reads no tip, as `check_pin` asks no GitHub read). A push to
        # the line between the trampoline's checkout and this read is a NOT JUDGED with its re-drive,
        # never a verdict
        if self.gh is not None:
            tip = tip_of(self.gh, self.repository, self.line)
            if tip != self.beta:
                raise Verdict(NOT_JUDGED, f"the judge's checkout is not the tip of {self.line}",
                              [f"the judge ran from {self.beta}; the line is {self.line}, whose tip is {tip}: "
                               "the line's rules judge, from the line's tip alone (the trampoline checks out the line)"],
                              act=self.redrive())

    # -- the head ----------------------------------------------------------------------------
    def read_head(self):
        try:
            self.git.ensure(self.head)
        except sh.Stop as error:
            raise Verdict(NOT_JUDGED, "the head's commit could not be fetched", [str(error)], act=self.redrive()) from error
        if self.event == "merge_group":
            self.group_base = self.group_base_of()
            if not self.git.is_ancestor(self.beta, self.group_base):
                behind = self.git.count(f"{self.group_base}..{self.beta}")
                raise Verdict(REFUSED, f"behind {self.line} by {behind} commits",
                              [f"the group's base {self.group_base} does not hold {self.line}'s tip {self.beta}: "
                               "the queue builds a new group once the pull request holds it"],
                              act=self.repush())
            return
        if self.git.is_ancestor(self.beta, self.head):
            return
        # a head behind the line is judged on its own change over its one merge base with the tip,
        # and only while the queue that judges its group on the tip is read active
        behind = self.git.count(f"{self.head}..{self.beta}")
        refused = [f"the head does not hold {self.line}'s tip {self.beta}: rebase it on {self.line} and push; "
                   "the next push is judged"]
        bases = self.git.merge_bases(self.beta, self.head)
        if len(bases) != 1:
            raise Verdict(REFUSED, f"behind {self.line} by {behind} commits",
                          refused + [f"the head and {self.line}'s tip have {len(bases) or 'no'} merge bases, not one: "
                                     "its own change does not read"], act=self.repush())
        unread = self.queue_guard()
        if unread is not None:
            raise Verdict(REFUSED, f"behind {self.line} by {behind} commits",
                          refused + [f"{unread}, so a head behind {self.line} is not judged on its own change"],
                          act=self.repush())
        self.merge_base, self.behind = bases[0], behind

    def queue_guard(self):
        """Whether the line's merge queue judges again what a head behind it lands: one GET of the
        rules active on the line, with the judge's own token. None when an active merge queue rule
        with the rebase or squash method and all-green grouping stands with a rule of the same ruleset that
        requires this check; the reason otherwise, a failed read among them. The sweep verifies the
        ruleset field by field (`ground_lines`); this read is the judgement's own."""
        return self.queue_read()[1]

    def queue_read(self):
        """The merge method of the line's active merge queue, by the one GET `queue_guard`
        describes: (method, None), or (None, the reason it does not read)."""
        what = f"the rules active on {self.line}"
        if self.gh is None:
            return None, f"{what} were not read (no GitHub read asked)"
        try:
            rules = self.gh.get(f"repos/{self.repository}/rules/branches/{self.line}")
        except GitHubError as error:
            return None, f"{what} did not read ({clean(error, LINE_LIMIT)})"
        return queue_rules_method(rules, what)

    def check_run_workflow(self):
        """A head behind the line carries stage R's file as the tip holds it. On a pull request
        GitHub runs the file of the merge ref it built, which the judge does not read; it reads the
        head's copy and holds a head behind the line to the tip's, so a head whose merge base is
        older than a change of that file is refused and a rebase answers it. A head that changes
        that file itself is the own stage R failure, never a success."""
        if self.merge_base is None or RUN_WORKFLOW in self.judge_paths:
            return
        if self.git.entry(self.head, RUN_WORKFLOW) != self.git.entry(self.beta, RUN_WORKFLOW):
            raise Verdict(REFUSED, f"the head's {RUN_WORKFLOW} is not {self.line}'s",
                          [f"the head carries a {RUN_WORKFLOW} other than {self.line}'s tip {self.beta}: the judge "
                           f"cannot read which copy stage R ran, so it holds a head behind {self.line} to the tip's; "
                           f"rebase it on {self.line} and push"], act=self.repush())

    def group_base_of(self):
        """The group's base for its pull request: the commit under the pull request's own commits
        in the group, each of them one commit on one parent. A queue that rebases lands as many as
        the pull request holds, as GitHub answers it; a queue that squashes lands one. The method
        is read from the line's active rules when the pull request holds more than one commit (one
        commit is one under either), and a method that does not read is no verdict."""
        number = (self.pr or {}).get("number")
        commits = (self.pr or {}).get("commits")
        if type(commits) is not int or not 1 <= commits <= GROUP_COMMITS:  # pylint: disable=unidiomatic-typecheck
            raise Verdict(NOT_JUDGED, f"pull request #{number}'s count of commits does not read",
                          [f"GitHub answered commits {clean(repr(commits), 40)} for pull request #{number}"],
                          act=self.redrive())
        landed, method = commits, "rebase or squash"
        if commits > 1:
            read, unread = self.queue_read()
            if unread is not None:
                raise Verdict(NOT_JUDGED, "the merge queue's method does not read",
                              [f"{unread}, so the base of pull request #{number}'s {commits} commits in the group "
                               "does not read"], act=self.redrive())
            landed, method = (1 if read == "SQUASH" else commits), read.lower()
        listed = self.git.run("rev-list", "--first-parent", "--parents", f"--max-count={landed}", self.head)
        rows = [line.split() for line in listed.stdout.decode().splitlines()]
        if len(rows) != landed or any(len(row) != 2 for row in rows):
            raise Verdict(REFUSED, f"the group is not pull request #{number}'s {landed} commits on one line of parents",
                          [f"the group's head {self.head} does not hold the pull request's {landed} commits each on one "
                           f"parent (the queue's method is {method}); its base for the pull request does not read"],
                          act=self.repush())
        return rows[-1][1]

    def blob_at(self, sha, path, word, what):
        found = self.git.entry(sha, path)
        if found is None:
            raise Verdict(word, f"{what} has no {path}", [f"{path} is absent at {sha}"], act=self.repush())
        mode, obj = found
        if mode != REGULAR:
            raise Verdict(REFUSED, f"{path} is not a regular file", [f"{path} has mode {mode} at {sha}; it must be {REGULAR}"],
                          act=self.repush())
        return self.git.blob(obj)

    # -- the class ---------------------------------------------------------------------------
    def classify(self):
        changes = self.git.changes(self.base, self.head)
        classes = {}
        for old, new, path in changes:
            kind = class_of(path)
            classes.setdefault(kind, []).append(path)
            if kind in ("J", "P", "W"):
                for mode in (old, new):
                    if mode not in (REGULAR, ABSENT):
                        raise Verdict(REFUSED, f"a judge, pin or column path has mode {mode}",
                                      [f"a path of class {kind} must be a regular file ({REGULAR}):"], [path],
                                      act=self.repush())
        core = [kind for kind in ("J", "P", "C") if kind in classes]
        if len(core) > 1:
            raise Verdict(REFUSED, f"one pull request changes {' and '.join(names_of(core))}",
                          ["a pull request changes at most one of the judge (J), the pin (P) and the crate (C); split it"],
                          [f"{kind}: {path}" for kind in core for path in classes[kind][:20]],
                          act=self.repush())
        if "W" in classes and "J" in classes:
            raise Verdict(REFUSED, "one pull request changes the judge and the column",
                          ["the column (W) rides with the crate, with the pin or alone, never with the judge (J)"],
                          act=self.repush())
        self.kind = "P" if "P" in classes else ("J" if "J" in classes else ("C" if "C" in classes else ("W" if "W" in classes else "N")))
        self.judge_paths = classes.get("J", [])
        return classes

    # -- the pin -----------------------------------------------------------------------------
    def check_pin(self):
        data = self.blob_at(self.head, PIN_PATH, REFUSED, "the head")
        if not PIN_TEXT.fullmatch(data):
            raise Verdict(REFUSED, "tests/sibling/PIN is not 40 lower-case hex digits and a newline",
                          [f"{PIN_PATH} must be one line of 40 lower-case hex digits and a newline ({len(data)} bytes found)"],
                          act=self.repush())
        self.pin = data[:40].decode()
        beta_pin = self.blob_at(self.base, PIN_PATH, NOT_JUDGED, self.against)
        self.beta_pin = beta_pin[:40].decode() if PIN_TEXT.fullmatch(beta_pin) else None
        if self.kind != "P" and self.pin != self.beta_pin:
            raise Verdict(REFUSED, "the pin moved outside a pin change", [f"head {self.pin}, {self.against} {self.beta_pin}"],
                          act=self.repush())
        if self.gh is None:
            self.unmade.append("the pin's place on the sibling's main (no GitHub read asked)")
            return
        try:
            answer = self.gh.get(f"repos/{SIBLING_REPOSITORY}/compare/{self.pin}...main")
        except GitHubError as error:
            if error.status == 404:
                raise Verdict(REFUSED, "the pin is not a commit of the sibling",
                              [f"{SIBLING_REPOSITORY} has no commit {self.pin} (404)"], act=self.repush()) from error
            raise Verdict(NOT_JUDGED, "GitHub did not answer the pin's comparison", [str(error)], act=self.redrive()) from error
        if answer.get("behind_by") != 0:
            raise Verdict(REFUSED, "the pin is not on the sibling's main",
                          [f"{SIBLING_REPOSITORY} compare {self.pin}...main: behind_by {answer.get('behind_by')!r}, "
                           "where a commit of main answers 0 (a commit only a fork carries is refused)"],
                          act=self.repush())

    # -- the column's rules ------------------------------------------------------------------
    def check_column(self, facts, beta_facts):
        head = json_blob(self.blob_at(self.head, COLUMN_PATH, REFUSED, "the head"), "the head's column")
        beta = json_blob(self.blob_at(self.base, COLUMN_PATH, NOT_JUDGED, self.against), f"{self.against}'s column", NOT_JUDGED)
        if not isinstance(head, dict):
            raise Verdict(REFUSED, "the head's column is not an object", act=self.repush())
        self.column = head
        lines = sh.explained_of(head.get("corpora") or {})
        if lines:
            raise Verdict(REFUSED, "the column carries an explained row or an abort witness",
                          ["zero divergences from the node and no explained row (the owner's ruling of 2026-11-10)"],
                          lines, act=self.repush())
        moved = []
        if head.get("sibling") != self.pin:
            moved.append(f"sibling: column {head.get('sibling')}, pin {self.pin}")
        if head.get("rules_pin") != facts.rules_pin:
            moved.append(f"rules_pin: column {head.get('rules_pin')}, staged {facts.rules_pin}")
        if {k: v for k, v in (head.get("withheld") or {}).items() if v} != facts.withheld:
            moved.append(f"withheld: column {json.dumps(head.get('withheld'), sort_keys=True)}, staged {json.dumps(facts.withheld, sort_keys=True)}")
        for name in sh.ALL:
            want = ((head.get("corpora") or {}).get(name) or {}).get("corpus_sha256")
            if want != facts.corpora[name]["corpus_sha256"]:
                moved.append(f"{name} corpus_sha256: column {want}, staged {facts.corpora[name]['corpus_sha256']}")
        if moved:
            raise Verdict(REFUSED, "the column was not recorded at the pin",
                          ["the column must be recorded at the head's pin (tests/sibling/CLAUDE.md's one command with --record)"],
                          moved, act=self.repush())
        if self.kind != "P":
            if beta.get("sibling") != head.get("sibling") or beta.get("rules_pin") != head.get("rules_pin"):
                raise Verdict(REFUSED, "the column moved its pin outside a pin change", act=self.repush())
            held = sh.held_at_the_pin(beta, head, head.get("corpora") or {}, head.get("words") or {})
            if held:
                raise Verdict(REFUSED, "the column moves more than words",
                              ["outside a pin change the column moves words alone: every count, corpus sha256, withheld "
                               f"count and verdict side equal to {self.against}'s"], held, act=self.repush())
            return
        problems = []
        for name in sorted(beta.get("corpora") or {}):
            if name not in (head.get("corpora") or {}):
                problems.append(f"{name}: a corpus of {self.against}'s column is dropped")
        for name, gone in sorted((head.get("withheld") or {}).items()):
            if gone > (beta.get("withheld") or {}).get(name, 0):
                problems.append(f"{name} withheld: {self.against} {(beta.get('withheld') or {}).get(name, 0)}, head {gone}")
        old_words, new_words = beta.get("words") or {}, head.get("words") or {}
        for name in sorted(old_words):
            for entry in sorted(old_words[name]):
                if entry not in (new_words.get(name) or {}):
                    problems.append(f"{name} {entry}: a judged entry is dropped")
                    continue
                before = beta_facts.lines.get(name, {}).get(entry)
                after = facts.lines.get(name, {}).get(entry)
                if before is not None and before == after and new_words[name][entry] != old_words[name][entry]:
                    problems.append(f"{name} {entry}: unchanged by the pin move, its words moved")
        if problems:
            if len(problems) > sh.NAMED:
                problems = problems[: sh.NAMED] + [f"and {len(problems) - sh.NAMED} more"]
            raise Verdict(REFUSED, "the pin move drops or rewords what it did not change",
                          ["a pin move drops no corpus and no judged entry, does not grow `withheld`, and keeps "
                           f"{self.against}'s words on every entry it left unchanged"], problems, act=self.repush())

    # -- the stamp ---------------------------------------------------------------------------
    def check_stamp(self, files, facts):
        try:
            stamp = sh.json_of(files, sh.STAMP, "the stamp")
            info = sh.json_of(files, sh.RUN_INFO, "the run's record")
        except sh.Stop as error:
            raise Verdict(NOT_JUDGED, "the artifact's stamp does not read", [str(error)], act=self.rerun()) from error
        if not isinstance(stamp, dict) or stamp.get("schema") != sh.STAMP_SCHEMA:
            raise Verdict(NOT_JUDGED, "the artifact's stamp has an unknown schema", act=self.rerun())
        if not isinstance(info, dict):
            raise Verdict(NOT_JUDGED, "the artifact's run record is not an object", act=self.rerun())
        differ = []
        if stamp.get("head_sha") != self.head:
            differ.append(f"head sha: stamp {stamp.get('head_sha')!r}, run {self.head}")
        if self.pr_number is not None:
            if stamp.get("pull_request") != self.pr_number and not (self.event == "workflow_dispatch" and stamp.get("pull_request") is None):
                differ.append(f"pull request: stamp {stamp.get('pull_request')!r}, judged {self.pr_number}")
        if stamp.get("sibling") != self.pin or info.get("sibling") != self.pin:
            differ.append(f"pin: stamp {stamp.get('sibling')!r}, record {info.get('sibling')!r}, head {self.pin}")
        if stamp.get("rules_pin") != facts.rules_pin or info.get("rules_pin") != facts.rules_pin:
            differ.append(f"rules pin: stamp {stamp.get('rules_pin')!r}, record {info.get('rules_pin')!r}, staged {facts.rules_pin}")
        if stamp.get("corpora") != facts.corpora:
            differ.append("corpora: the stamp's sha256 and withheld counts are not the staged ones")
        if {k: v for k, v in (info.get("withheld") or {}).items() if v} != facts.withheld:
            differ.append("withheld: the record's counts are not the staged ones")
        if list(info.get("corpora") or []) != list(sh.ALL):
            differ.append("corpora: the record does not name the nine")
        if differ:
            raise Verdict(NOT_JUDGED, "the artifact's stamp differs from what the judge read",
                          ["the stamp is compared and never used:"], differ, act=self.rerun())

    # -- the verdict -------------------------------------------------------------------------
    def verdict(self, files, facts):
        try:
            manifest = sh.json_of(files, "bsv-rs/manifest.json", "the manifest")
            if not isinstance(manifest, dict):
                raise sh.Stop("the manifest is not an object")
            code, lines = sh.judge_run(files, WHERE, list(sh.ALL), manifest, self.column, facts.as_run(), COLUMN_PATH)
        except sh.Stop as stop:
            raise Verdict(NOT_JUDGED, "the run's files did not judge", [], stop.lines + [str(stop)], act=self.rerun()) from stop
        if code != 0:
            raise Verdict(RED, "the run differs from the node or from the column",
                          ["a divergence from the node's verdict or a word moved from the column, named below:"],
                          lines, act=self.repush())
        return lines

    # -- the acts ----------------------------------------------------------------------------
    def redrive(self):
        if not self.run_id:
            return None
        return f"gh workflow run sibling-judge.yml --repo {self.repository} --ref main -f run_id={self.run_id}"

    def rerun(self):
        if not self.run_id:
            return None
        return f"gh run rerun {self.run_id} --repo {self.repository}"

    def repush(self):
        if self.group_base:
            branch = ((self.pr or {}).get("head") or {}).get("ref")
            branch = clean(branch, 200) if branch else "the pull request's branch"
            return (f"# push a commit that fixes it to {branch} and queue the pull request again "
                    "(its next group is judged)")
        branch = ((self.pr or {}).get("head") or {}).get("ref")
        branch = shlex.quote(clean(branch)) if branch else "<the pull request's branch>"
        return (f"# push a commit that fixes it to the pull request's branch (the push is judged), or:\n"
                f"gh workflow run sibling-run.yml --repo {self.repository or 'Calhooon/bsv-rs'} --ref {branch}")


def names_of(kinds):
    words = {"J": "the judge", "P": "the pin", "C": "the crate", "W": "the column", "N": "words"}
    return [words[kind] for kind in kinds]


def identity(gh, repository, repository_id, run_id):
    """(run, pull request, line) for a stage R run of this repository on an open pull request owed
    a check (`is_owed`: into the line), the head as the run answers it; Silent otherwise. A run of
    a merge group names its pull request by its branch (`group_pull_request`)."""
    run = gh.get(f"repos/{repository}/actions/runs/{run_id}")
    if run.get("path") != RUN_WORKFLOW:
        raise Silent(f"run {run_id} is not {RUN_WORKFLOW} (by its path)")
    if (run.get("head_repository") or {}).get("id") != repository_id:
        raise Silent(f"run {run_id}'s head is not this repository's")
    if run.get("event") not in EVENTS:
        raise Silent(f"run {run_id}'s event is not pull_request, workflow_dispatch or merge_group")
    head = run.get("head_sha") or ""
    if not SHA.fullmatch(head):
        raise Silent(f"run {run_id} names no head sha")
    line = MAIN
    if run.get("event") == "merge_group":
        return run, group_pull_request(gh, repository, repository_id, line, run_id, run), line
    pulls = gh.get(f"repos/{repository}/commits/{head}/pulls")
    for pr in sorted(pulls if isinstance(pulls, list) else [], key=lambda p: p.get("number") or 0):
        if (
            pr.get("state") == "open"
            and (pr.get("head") or {}).get("sha") == head
            and ((pr.get("head") or {}).get("repo") or {}).get("id") == repository_id
            and ((pr.get("base") or {}).get("repo") or {}).get("id") == repository_id
            and is_owed(line, pr)
        ):
            return run, pr, line
    raise Silent(f"no open pull request into {line} from this repository has head {head}")


def group_pull_request(gh, repository, repository_id, line, run_id, run):
    """The pull request a merge group's run was built for: its branch is a branch of the line's
    merge queue, and the pull request it names is open, into the line and from this repository
    (`is_owed`), as `identity` asks of a pull request's run; Silent otherwise. Its head is not the
    group's head (the group holds its commits on the group's base), and is not compared."""
    branch = run.get("head_branch")
    found = QUEUE_BRANCH.fullmatch(branch) if isinstance(branch, str) else None
    if found is None:
        raise Silent(f"run {run_id}'s branch {clean(repr(branch), 200)} is not a branch of a merge queue")
    if found.group("base") != line:
        raise Silent(f"run {run_id} is a group of {clean(found.group('base'), 100)}'s merge queue, not of {line}'s")
    number = int(found.group("number"))
    pr = gh.get(f"repos/{repository}/pulls/{number}")
    if (
        isinstance(pr, dict)
        and pr.get("number") == number
        and pr.get("state") == "open"
        and ((pr.get("head") or {}).get("repo") or {}).get("id") == repository_id
        and ((pr.get("base") or {}).get("repo") or {}).get("id") == repository_id
        and (pr.get("base") or {}).get("ref") == line
        and is_owed(line, pr)
    ):
        return pr
    raise Silent(f"run {run_id}'s group names pull request #{number}, which is no open pull request into {line} "
                 "from this repository")


# how long a judgement waits for a newer stage R run of its head still running, and how often it
# asks (the judge job's `timeout-minutes` is 10)
WAIT_SECONDS = 300
POLL_SECONDS = 15


def is_stage_r(run, repository_id):
    """Whether a run record is a stage R run of this repository: its path (never its name), its
    head's repository and its event. The open pull request is `identity()`'s."""
    return (isinstance(run, dict) and run.get("path") == RUN_WORKFLOW
            and (run.get("head_repository") or {}).get("id") == repository_id
            and run.get("event") in EVENTS)


def runs_of(gh, repository, repository_id, head):
    """The stage R runs of a head, by id, as GitHub lists them."""
    listing = gh.get(f"repos/{repository}/actions/workflows/sibling-run.yml/runs?head_sha={head}&per_page=100")
    return {r["id"]: r for r in (listing.get("workflow_runs") or [])
            if is_stage_r(r, repository_id) and r.get("head_sha") == head and isinstance(r.get("id"), int)}


def resolve(gh, repository, repository_id, run_id, wait=0, sleep=None, clock=None):
    """The run a judgement of `run_id` judges: the newest stage R run of the same head, completed,
    at its latest attempt; (run id, attempt). The calling run must itself be a stage R run of this
    repository (a decoy named `sibling-run` at another path calls nothing). When the newest run
    (or the newest attempt) is still running the judgement waits up to `wait` seconds for it and
    then posts nothing, a line in the log (`Silent`): the sweep names the head. The wait is bounded
    twice (#958): by its count of reads and by the clock, the reads' own time counted, so slow
    reads cannot stretch it past `wait` seconds and one read."""
    run = gh.get(f"repos/{repository}/actions/runs/{run_id}")
    if run.get("path") != RUN_WORKFLOW:
        raise Silent(f"run {run_id} is not {RUN_WORKFLOW} (by its path)")
    if (run.get("head_repository") or {}).get("id") != repository_id:
        raise Silent(f"run {run_id}'s head is not this repository's")
    if run.get("event") not in EVENTS:
        raise Silent(f"run {run_id}'s event is not pull_request, workflow_dispatch or merge_group")
    head = run.get("head_sha") or ""
    if not SHA.fullmatch(head):
        raise Silent(f"run {run_id} names no head sha")
    sleep = sleep or time.sleep
    clock = clock or time.monotonic
    wait = max(0, int(wait))
    polls = wait // POLL_SECONDS
    started = clock()
    pending = None
    for at in range(polls + 1):
        runs = runs_of(gh, repository, repository_id, head)
        runs.setdefault(run_id, run)
        newest = runs[max(runs)]
        attempt = newest.get("run_attempt") or 1
        if newest.get("status") == "completed" and isinstance(attempt, int):
            return newest["id"], attempt
        pending = f"run {newest['id']} attempt {attempt}"
        if at == polls or clock() - started + POLL_SECONDS > wait:
            break
        sleep(POLL_SECONDS)
    raise Silent(f"run {run_id} of head {head}: the newest stage R run of the head, {pending}, is still running; "
                 f"the sweep names the head (re-judge it once it completes)")


def newest_check(gh, repository, head, app_id):
    """The newest completed check of this App on the head, or None: a check counts only when its
    app id is the configured one (a check with no app, a null app or another App's never does),
    and of several the highest id is the newest, the one the head's state reads."""
    answer = gh.get(f"repos/{repository}/commits/{head}/check-runs?check_name={CHECK_NAME}&app_id={app_id}&per_page=100")
    mine = [c for c in answer.get("check_runs") or []
            if isinstance(c, dict) and c.get("status") == "completed"
            and isinstance(c.get("app"), dict) and c["app"].get("id") == app_id]
    if not mine:
        return None
    return max(mine, key=lambda c: c["id"] if type(c.get("id")) is int else -1)  # pylint: disable=unidiomatic-typecheck


def not_judged_title(check):
    """The title of a check that is a `NOT JUDGED` failure, or None for a verdict. `NOT JUDGED`
    is no verdict of the head (#958): stage R, the artifact, the trampoline or GitHub failed, and
    a re-judge is owed. Anything else a completed check of the App carries stands as its verdict."""
    title = (check.get("output") or {}).get("title") if isinstance(check.get("output"), dict) else None
    if check.get("conclusion") == "failure" and isinstance(title, str) and title.startswith(NOT_JUDGED):
        return title
    return None


def standing(gh, repository, head, app_id):
    """Whether a verdict of this App stands on the head: its newest completed check, unless that
    check is a `NOT JUDGED` failure."""
    check = newest_check(gh, repository, head, app_id)
    return check is not None and not_judged_title(check) is None


def judge(args, gh, out):
    """The rules in order; returns the Check written. Its scratch (the sibling's staged corpora,
    the artifact's zip) is removed after."""
    temp = Path(tempfile.mkdtemp(prefix="sibling-judge-", dir=args.temp))
    try:
        return _judge(args, gh, temp)
    finally:
        shutil.rmtree(temp, ignore_errors=True)


def _judge(args, gh, temp):
    check = Check()
    git = Git(args.judge)
    j = Judgment(gh, git, temp, args.sibling_url, args.repository, args.repository_id, dry=args.dry_run)
    j.unmade = []
    j.notes = []
    j.pr_number = None
    try:
        try:
            if args.dry_run:
                j.unmade += ["the run's identity", "the superseded test", "the artifact's record",
                             "the self-check against the line's tip"]
                j.line = MAIN
                j.head = args.head
                j.pr_number = sh.pull_request_of(args.pull_request)
                j.event = "pull_request" if j.pr_number else "workflow_dispatch"
                j.lines(None)
                if args.beta:
                    j.beta = git.rev_parse(args.beta)
            else:
                target, j.attempt = resolve(gh, args.repository, args.repository_id, args.run_id,
                                            wait=getattr(args, "wait", 0) or 0, sleep=getattr(args, "sleep", None),
                                            clock=getattr(args, "clock", None))
                j.run_id = target
                check.run, check.attempt = target, j.attempt
                run, pr, j.line = identity(gh, args.repository, args.repository_id, target)
                j.run, j.pr, j.head, j.event = run, pr, run["head_sha"], run["event"]
                j.pr_number = pr.get("number")
                if (target, j.attempt) != (args.run_id, args.attempt or j.attempt):
                    j.notes = [f"Called for run {args.run_id} attempt {args.attempt or 'latest'}; judged the newest "
                                f"stage R run of the head, run {target} attempt {j.attempt} (one verdict per head)"]
                j.lines(args.workflow_sha)
            j.read_head()
            j.classify()
            j.check_run_workflow()
            j.check_pin()
            pins = [j.pin] + ([j.beta_pin] if j.kind == "P" and j.beta_pin and j.beta_pin != j.pin else [])
            sibling = fetch_sibling(temp / "sibling", args.sibling_url, pins) if not args.sibling else Path(args.sibling)
            try:
                facts = Facts(sibling, j.pin, temp)
                beta_facts = Facts(sibling, j.beta_pin, temp) if j.kind == "P" and j.beta_pin and j.beta_pin != j.pin else facts
            except sh.Stop as stop:
                raise Verdict(NOT_JUDGED, "the sibling at the pin did not stage", [str(stop)], act=j.redrive()) from stop
            j.check_column(facts, beta_facts)
            files = j.artifact_files(args) if not args.dry_run else local_artifact(args.artifact)
            j.check_stamp(files, facts)
            lines = j.verdict(files, facts)
            if RUN_WORKFLOW in j.judge_paths:
                # the head's `sibling-run.yml` differs from the line's (a changed path of the diff), so
                # stage R ran the head's own file and its artifact is what that file wrote: every
                # entry agreed, and still no success is posted (the conclusion stays `failure`)
                check.title = clean(f"{OWN_STAGE_R}: {', '.join(j.judge_paths)}", 240)
                check.text = bounded(j.header() + [
                    "Every entry's verdict is the node's and every word the column's, in an artifact the head's own "
                    f"{RUN_WORKFLOW} wrote: GitHub ran that file, not {j.line}'s, so this agreement is not the judge's.",
                    f"No success is posted on such a head; a repository administrator lifts sibling-judge from {j.line}'s "
                    "protection for its one merge after its reads, and restores it (RELEASING.md step 25).",
                    *j.notes, *[f"Not made in a dry run: {what}" for what in j.unmade]], lines, None)
            else:
                check.title = f"JUDGE CHANGE: {', '.join(j.judge_paths)}" if j.judge_paths else GREEN
                if j.merge_base:
                    # a head behind the line: what was judged opens the title, so the check's summary
                    # never reads as a verdict on the tip
                    check.title = (f"{GREEN} {j.behind_words()}" if not j.judge_paths else
                                   f"{JUDGE_CHANGE} {j.behind_words()}: {', '.join(j.judge_paths)}")
                check.title = clean(check.title, 240)
                check.text = bounded(j.header() + ["Every entry's verdict is the node's and every word the column's.",
                                                   *j.notes, *[f"Not made in a dry run: {what}" for what in j.unmade]],
                                     lines, None)
                check.passed()
        except Verdict as verdict:
            check.post = verdict.post
            change = f" (JUDGE CHANGE: {', '.join(j.judge_paths)})" if j.judge_paths else ""
            check.title = clean(f"{verdict.word}{change}: {verdict.reason}", 240)
            own = j.header() + verdict.own + j.notes + [f"Not made in a dry run: {what}" for what in j.unmade]
            check.text = bounded(own, verdict.quoted, verdict.act or "# re-drive the judge for the same run")
    except Silent as silent:
        check.post = "no"
        check.title = f"{NOT_JUDGED}: no check is posted"
        check.text = ""
        print(f"sibling_judge: no check: {silent}", flush=True)
    except (GitHubError, sh.Stop) as error:
        check.post = "yes"
        check.title = f"{NOT_JUDGED}: the judge could not read what it needs"
        # a read that failed before the run judged was known (`resolve`'s own): the re-judge names
        # the run called, which resolves again to the newest run of its head
        called = rejudge_of_the_call(args)
        check.text = bounded(j.header(), [f"{type(error).__name__}: {error}"], j.redrive() or called)
    return check


def rejudge_of_the_call(args):
    """The re-judge of the run a judgement was called for, or None in a dry run."""
    if getattr(args, "dry_run", False) or not getattr(args, "run_id", None):
        return None
    return f"gh workflow run sibling-judge.yml --repo {args.repository} --ref main -f run_id={args.run_id}"


def local_artifact(path):
    path = Path(path)
    try:
        if path.is_dir():
            return read_artifact(pack(path, None))
        return read_artifact(path.read_bytes())
    except sh.Stop as stop:
        raise Verdict(NOT_JUDGED, "the artifact is refused", [str(stop)]) from stop


def instant(text):
    """A GitHub timestamp (`2026-11-12T10:07:37Z`, fractional seconds or a numeric offset
    allowed) as an aware datetime in UTC, or None for anything else. Two times are compared as
    times, never as strings, so no cut of either text can move the verdict."""
    if not isinstance(text, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})", text):
        return None
    body, zone = (text[:-1], "+00:00") if text.endswith("Z") else (text[:-6], text[-6:])
    if "." in body:
        body, fraction = body.split(".")
        body = f"{body}.{fraction[:6].ljust(6, '0')}"
    try:
        return datetime.fromisoformat(body + zone).astimezone(timezone.utc)
    except ValueError:
        return None


def _artifact_files(self, args):
    """The one unexpired `sibling-raw` artifact a successful attempt uploaded, read in memory.
    Stage R uploads with `overwrite: true`, so a re-run replaces the artifact of the attempt before
    it; where GitHub still lists that one, an artifact created before this attempt started is not
    this attempt's and is not counted."""
    state = self.gh.get(f"repos/{self.repository}/actions/runs/{self.run_id}/attempts/{self.attempt}")
    conclusion = state.get("conclusion")
    if conclusion != "success":
        failed = []
        try:
            jobs = self.gh.get(f"repos/{self.repository}/actions/runs/{self.run_id}/attempts/{self.attempt}/jobs?per_page=100")
            for job in jobs.get("jobs") or []:
                for step in job.get("steps") or []:
                    if step.get("conclusion") == "failure":
                        failed.append(f"{job.get('name')}: {step.get('name')}")
        except GitHubError:
            failed.append("(the jobs listing did not answer)")
        raise Verdict(NOT_JUDGED, f"stage R ended {clean(str(conclusion), 40)}",
                      [f"stage R's run ended {clean(str(conclusion), 40)}; the artifact is unread. Failed steps:"],
                      failed or ["(none named)"], act=self.rerun())
    listing = self.gh.get(f"repos/{self.repository}/actions/runs/{self.run_id}/artifacts?per_page=100&name={ARTIFACT_NAME}")
    found = [
        a for a in (listing.get("artifacts") or [])
        if a.get("name") == ARTIFACT_NAME
        and (a.get("workflow_run") or {}).get("id") == self.run_id
        and (a.get("workflow_run") or {}).get("head_sha") == self.head
        and (a.get("workflow_run") or {}).get("head_repository_id") == self.repository_id
    ]
    started = instant(state.get("run_started_at"))
    if started is None:
        raise Verdict(NOT_JUDGED, f"the start of attempt {self.attempt} does not read as a time",
                      [f"run {self.run_id} attempt {self.attempt}: run_started_at "
                       f"{clean(str(state.get('run_started_at')), 60)} is not a UTC time"], act=self.rerun())
    unread = [a for a in found if instant(a.get("created_at")) is None]
    if unread:
        raise Verdict(NOT_JUDGED, "an artifact's creation time does not read as a time",
                      [f"artifact {clean(str(a.get('id')), 30)}: created_at {clean(str(a.get('created_at')), 60)} "
                       "is not a UTC time" for a in unread], act=self.rerun())
    found = [a for a in found if instant(a["created_at"]) >= started]
    live = [a for a in found if not a.get("expired")]
    if len(live) != 1:
        post = "unless-standing" if (self.event == "workflow_dispatch" and not live) else "yes"
        raise Verdict(NOT_JUDGED, f"{len(live)} unexpired {ARTIFACT_NAME} artifacts of attempt {self.attempt}, not one",
                      [f"run {self.run_id} attempt {self.attempt} has {len(found)} {ARTIFACT_NAME} artifacts of its head, "
                       f"{len(live)} unexpired"],
                      act=self.rerun(), post=post)
    self.artifact = live[0]
    if (self.artifact.get("size_in_bytes") or 0) > ARTIFACT_LIMIT:
        raise Verdict(NOT_JUDGED, "the artifact is refused", [f"declared at {self.artifact.get('size_in_bytes')} bytes"], act=self.rerun())
    dest = self.temp / f"sibling-raw-{self.artifact.get('id')}.zip"
    try:
        data = self.gh.download(f"repos/{self.repository}/actions/artifacts/{self.artifact.get('id')}/zip", dest).read_bytes()
        return read_artifact(data)
    except sh.Stop as stop:
        raise Verdict(NOT_JUDGED, "the artifact is refused", [str(stop)], act=self.rerun()) from stop


def write_outputs(check, path):
    text = base64.b64encode(check.text.encode()).decode()
    lines = [f"post={check.post}", f"conclusion={check.conclusion}", f"title={clean(check.title, 240)}", f"text={text}"]
    # the run and attempt judged, empty when the judgement named none: `report` posts the verdict
    # only on the run it resolves itself (#958)
    lines += [f"run={'' if check.run is None else int(check.run)}", f"attempt={'' if check.attempt is None else int(check.attempt)}"]
    with open(path, "a", encoding="utf-8") as output:
        output.write("\n".join(lines) + "\n")


def command_judge(args, gh=None):
    if args.dry_run:
        for name in ("artifact", "head", "judge"):
            if not getattr(args, name):
                print(f"sibling_judge: --dry-run needs --{name}", file=sys.stderr)
                return 1
        check = judge(args, gh, None)
        print(f"post: {check.post}")
        print(f"conclusion: {check.conclusion}")
        print(f"title: {check.title}")
        print("text:")
        print(check.text)
        return 0
    for name in ("run_id", "repository", "repository_id", "workflow_sha", "output"):
        if getattr(args, name) in (None, ""):
            print(f"sibling_judge: judge needs --{name.replace('_', '-')}", file=sys.stderr)
            return 1
    gh = gh or GitHub()
    try:
        check = judge(args, gh, args.output)
    except Exception as error:  # pylint: disable=broad-except
        check = Check()
        check.title = f"{NOT_JUDGED}: the judge failed ({type(error).__name__})"
        check.text = bounded([f"Called for stage R run {args.run_id}; the judge failed before it wrote which run it judged "
                              "(a re-judge of the run called judges the newest stage R run of its head)"], [],
                             f"gh workflow run sibling-judge.yml --repo {args.repository} --ref main -f run_id={args.run_id}")
    try:
        write_outputs(check, args.output)
    except OSError as error:
        print(f"sibling_judge: the outputs could not be written ({type(error).__name__})", file=sys.stderr)
        return 1
    print(f"sibling_judge: post {check.post}, conclusion {check.conclusion}", flush=True)
    return 0


def outputs_of(env):
    """The judge job's four outputs, or None when any is absent or malformed."""
    post, conclusion, title, text = (env.get(k) for k in ("POST", "CONCLUSION", "TITLE", "TEXT"))
    if post not in ("yes", "no", "unless-standing") or conclusion not in ("success", "failure") or not title:
        return None
    try:
        decoded = base64.b64decode(text or "", validate=True).decode()
    except (ValueError, UnicodeDecodeError):
        return None
    return post, conclusion, clean(title, 240), decoded[:TEXT_LIMIT]


NUMBER = re.compile(r"[1-9][0-9]{0,19}")


def judged_of(env):
    """The run and attempt the judge job says it judged, from `JUDGED_RUN` and `JUDGED_ATTEMPT`:
    `None` when the trampoline hands on neither name (the file before the sitting that adds them:
    `report` then reads the outputs as it did), `()` when both are empty (the judgement named no
    run), `(run, attempt)` when both read as positive integers, and `False` for anything else."""
    run, attempt = env.get("JUDGED_RUN"), env.get("JUDGED_ATTEMPT")
    if run is None and attempt is None:
        return None
    if run == "" and attempt == "":
        return ()
    if isinstance(run, str) and isinstance(attempt, str) and NUMBER.fullmatch(run) and NUMBER.fullmatch(attempt):
        return int(run), int(attempt)
    return False


def command_report(args, gh=None, env=None):
    gh = gh or GitHub()
    env = os.environ if env is None else env
    try:
        # the same resolution as the judge's, with no wait: the run judged is the newest completed
        # stage R run of the head, and the identity is read on it
        target, attempt = resolve(gh, args.repository, args.repository_id, args.run_id)
        run, _, _ = identity(gh, args.repository, args.repository_id, target)
    except Silent as silent:
        print(f"sibling_judge: no check: {silent}", flush=True)
        return 0
    except GitHubError as error:
        print(f"sibling_judge: could not read the run ({error})", file=sys.stderr)
        return 1
    head = run["head_sha"]
    redrive = f"gh workflow run sibling-judge.yml --repo {args.repository} --ref main -f run_id={target}"
    called = [f"Called for run {args.run_id}; the head's newest stage R run is run {target}"] if target != args.run_id else []
    got = outputs_of(env)
    if args.judge_result != "success" or got is None:
        why = f"the judge job ended {clean(args.judge_result, 40)}" if args.judge_result != "success" else "the judge's outputs are absent or malformed"
        post, conclusion, title = "yes", "failure", f"{NOT_JUDGED}: {why}"
        text = bounded([f"stage R run {target} attempt {attempt}", *called, why], [], redrive)
    else:
        post, conclusion, title, text = got
        if conclusion == "success" and not is_success_title(title):
            conclusion = "failure"
        judged = judged_of(env)
        if post != "no" and (judged is False or (judged == () and conclusion == "success")):
            # a success must name its run, and a name that does not read is no name
            post, conclusion = "yes", "failure"
            title = f"{NOT_JUDGED}: the judge's outputs do not name the run it judged"
            text = bounded([f"stage R run {target} attempt {attempt}", *called,
                            "the judge's outputs do not name the run it judged; no verdict is posted without it"], [], redrive)
        elif post != "no" and judged and judged != (target, attempt):
            # a newer run or attempt of the head completed between the two jobs: the verdict in the
            # outputs is another run's, and is not posted on this one (an `unless-standing` stays so:
            # nothing over a standing verdict)
            post, conclusion = ("unless-standing" if post == "unless-standing" else "yes"), "failure"
            title = f"{NOT_JUDGED}: a newer stage R run of the head completed after the judge read it"
            text = bounded([f"stage R run {target} attempt {attempt}", *called,
                            f"the judge job judged run {judged[0]} attempt {judged[1]}; the head's newest stage R run is now "
                            f"run {target} attempt {attempt}, and one run's verdict is not posted for another"], [], redrive)
    if post == "no":
        # report's own reading owes a check (the run judged is completed and its identity holds):
        # the judge's `no` is not trusted over it, and a failure names the re-judge
        post, conclusion = "yes", "failure"
        title = f"{NOT_JUDGED}: the judge posted nothing where a check is owed"
        text = bounded([f"stage R run {target} attempt {attempt}", *called,
                        "the judge job said no check; the report job, reading the run again, owes one"], [], redrive)
    if post == "unless-standing":
        # the judge's word for a failure whose artifact is gone: never a success, whatever the outputs say
        conclusion = "failure"
    try:
        if post == "unless-standing" and standing(gh, args.repository, head, args.app_id):
            print("sibling_judge: no check: a verdict of the App stands on the head", flush=True)
            return 0
        body = {
            "name": CHECK_NAME,
            "head_sha": head,
            "status": "completed",
            "conclusion": conclusion,
            "output": {"title": title, "summary": title, "text": text},
        }
        if args.details_url:
            body["details_url"] = args.details_url
        try:
            gh.post(f"repos/{args.repository}/check-runs", body)
        except GitHubError as error:
            if error.status != 422:
                raise
            bare = {**body, "conclusion": "failure", "output": {"title": title, "summary": title}}
            gh.post(f"repos/{args.repository}/check-runs", bare)
    except GitHubError as error:
        print(f"sibling_judge: could not report ({error})", file=sys.stderr)
        return 1
    print(f"sibling_judge: posted {conclusion} on {head}", flush=True)
    return 0


def command_owed(args, gh=None):
    """Whether a check is owed for a run, with no key: `owed=no` exactly where `report` posts
    nothing (its own two reads, `resolve` with no wait and `identity`, say so), `owed=yes`
    otherwise. A read that fails, or an answer that does not read, is `yes`: the question is left
    to `report`, so no failure here can silence a check. Writes one line to the output file and
    nothing to GitHub."""
    gh = gh or GitHub()
    owed = "yes"
    try:
        target, _ = resolve(gh, args.repository, args.repository_id, args.run_id)
        identity(gh, args.repository, args.repository_id, target)
    except Silent as silent:
        owed = "no"
        print(f"sibling_judge: no check is owed: {silent}", flush=True)
    except Exception as error:  # pylint: disable=broad-except
        print(f"sibling_judge: could not read whether a check is owed ({type(error).__name__}: {clean(error, LINE_LIMIT)}); "
              "owed=yes, report decides", flush=True)
    try:
        with open(args.output, "a", encoding="utf-8") as output:
            output.write(f"owed={owed}\n")
    except (OSError, TypeError) as error:
        print(f"sibling_judge: the output could not be written ({type(error).__name__})", file=sys.stderr)
        return 1
    print(f"sibling_judge: owed {owed}", flush=True)
    return 0


ENVIRONMENT = "sibling-judge"


def environment_line(gh, repository):
    """The two settings outside every file that hold the key, read back (tests/sibling/CLAUDE.md,
    "What the judge does not hold"): the environment's `can_admins_bypass` and the branches its
    deployment policy admits, which must be `main` alone. One line; a setting that does not read
    says so. A read-back for the person who runs the sweep, never a gate."""
    head = f"environment {ENVIRONMENT}"
    try:
        found = gh.get(f"repos/{repository}/environments/{ENVIRONMENT}")
        if not isinstance(found, dict):
            raise GitHubError(0, "the answer is no object")
    except GitHubError as error:
        return f"{head}: not read ({clean(error, LINE_LIMIT)})"
    bypass = found.get("can_admins_bypass")
    bypass = str(bypass).lower() if isinstance(bypass, bool) else "not read"
    policy = found.get("deployment_branch_policy")
    if policy is None:
        branches, alone = "every branch", False
    elif not isinstance(policy, dict):
        branches, alone = "not read", None
    elif not policy.get("custom_branch_policies"):
        branches, alone = ("every protected branch" if policy.get("protected_branches") else "not read"), False
    else:
        try:
            listed = gh.get(f"repos/{repository}/environments/{ENVIRONMENT}/deployment-branch-policies?per_page=100")
            entries = listed.get("branch_policies") if isinstance(listed, dict) else None
            if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
                raise GitHubError(0, "the answer names no branch policies")
            alone = len(entries) == 1 and entries[0].get("name") == "main" and entries[0].get("type") == "branch"
            names = sorted(clean(e.get("name"), 100) + ("" if e.get("type") == "branch" else f" [{clean(e.get('type'), 20)}]")
                           for e in entries)
            branches = ", ".join(names) or "none"
        except GitHubError as error:
            branches, alone = f"not read ({clean(error, LINE_LIMIT)})", None
    note = {True: " (main alone)", False: " (NOT main alone: the key's environment must admit main alone)", None: ""}[alone]
    return f"{head}: can_admins_bypass {bypass}; deployment branches: {branches}{note}"


# What the judge's soundness rests on (RELEASING.md step 25): main's merge queue ruleset. A green
# check is on the tree it judged; the queue builds every landing on the tip, the judge judges the
# group's head (event `merge_group`) and the queue fast-forwards main to that commit, so the tree
# that lands is the tree judged. That holds while the ruleset is active on main, requires the queue
# with the rebase or the squash method (a group is its pull request's commits each on one parent, or
# one commit of them all, as the judge reads it) and all-green grouping (every entry's own group green), requires the classic
# protection's contexts with their app ids, and lets no actor bypass it. The classic flag
# `strict` (a head must hold the tip to merge) is read back and reported, never asked. A green on a
# pull request's head behind the tip is a verdict on its own change alone and rests on the same
# queue: each such judgement reads the rules active on the line itself (`queue_guard`).
QUEUE_METHODS = ("REBASE", "SQUASH")
QUEUE_METHOD_WORDS = " or ".join(QUEUE_METHODS)
QUEUE_GROUPING = "ALLGREEN"


class Recorder:
    """A GitHub whose answers to reads are kept by path, so the sweep can write the ground it read
    (`sweep --record`): a test's fixture made from the GETs themselves, never typed."""

    def __init__(self, gh):
        self.gh = gh
        self.answers = {}

    def get(self, path):
        answer = self.gh.get(path)
        self.answers[path] = answer
        return answer


def reach(ruleset, line, default_branch):
    """Which exact form of the ruleset's ref condition puts refs/heads/<line> in its reach, or None
    with the reason. No pattern is matched: GitHub matches a pattern as `File::FNM_PATHNAME` does
    (its `*` does not cross `/`), and this sweep verifies no matcher of its own against it. The
    reach is read only when the include list holds `refs/heads/<line>` exactly, `~ALL`, or
    `~DEFAULT_BRANCH` with the repository's default branch read as <line>, and the exclude list is
    empty; anything else is a refusal naming the field. Gives (form, None) or (None, reason)."""
    ref = f"refs/heads/{line}"
    conditions = ruleset.get("conditions")
    names = conditions.get("ref_name") if isinstance(conditions, dict) else None
    if not isinstance(names, dict):
        return None, "conditions.ref_name not read"
    include, exclude = names.get("include"), names.get("exclude")
    if not isinstance(include, list) or not isinstance(exclude, list):
        return None, "conditions.ref_name.include or .exclude not read"
    if exclude:
        return None, (f"conditions.ref_name.exclude {clean(repr(exclude), 200)}: the sweep cannot verify the "
                      f"ruleset's reach (it verifies an empty exclude list alone)")
    if ref in include:
        return ref, None
    if "~ALL" in include:
        return "~ALL", None
    if "~DEFAULT_BRANCH" in include:
        if default_branch == line:
            return f"~DEFAULT_BRANCH (the default branch read as {line})", None
        read = "not read" if default_branch is None else f"read as {clean(repr(default_branch), 100)}"
        return None, (f"conditions.ref_name.include ~DEFAULT_BRANCH: the default branch {read}, so the sweep "
                      f"cannot verify the ruleset's reach of {ref}")
    return None, (f"conditions.ref_name.include {clean(repr(include), 200)}: the sweep cannot verify the "
                  f"ruleset's reach of {ref} (it reads {ref}, ~ALL or ~DEFAULT_BRANCH alone, no pattern)")


def queue_rules_method(rules, what):
    """(the merge method, None) when the rules active on a branch (`GET rules/branches/<branch>`)
    hold a merge queue rule with a method of `QUEUE_METHODS` and all-green grouping and, of the same
    ruleset, a required status checks rule naming this check; (None, the reason) otherwise. Only an
    active ruleset's rules are answered there."""
    if not isinstance(rules, list):
        return None, f"{what} did not read as a list"
    by_set = {}
    for rule in rules:
        if isinstance(rule, dict) and type(rule.get("ruleset_id")) is int:  # pylint: disable=unidiomatic-typecheck
            by_set.setdefault(rule["ruleset_id"], []).append(rule)
    for found in by_set.values():
        queues = [r.get("parameters") or {} for r in found if r.get("type") == "merge_queue"]
        checks = [r.get("parameters") or {} for r in found if r.get("type") == "required_status_checks"]
        methods = [q.get("merge_method") for q in queues if isinstance(q, dict)
                   and q.get("merge_method") in QUEUE_METHODS and q.get("grouping_strategy") == QUEUE_GROUPING]
        if methods and any(
                isinstance(c, dict) and isinstance(c.get("required_status_checks"), list)
                and any(isinstance(e, dict) and e.get("context") == CHECK_NAME for e in c["required_status_checks"])
                for c in checks):
            return methods[0], None
    return None, (f"{what} hold no active merge queue rule ({QUEUE_METHOD_WORDS}, {QUEUE_GROUPING}) beside a rule of its "
                  f"ruleset requiring {CHECK_NAME}")


def checks_of(entries, key):
    """A list of required checks as a set of (context, app id); None when it does not read."""
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        return None
    return {(e.get("context"), e.get(key)) for e in entries}


def queue_method_of(ruleset):
    """The merge method a ruleset's merge queue rule names; None when it has none."""
    return next(((r.get("parameters") or {}).get("merge_method") for r in ruleset.get("rules") or []
                 if isinstance(r, dict) and r.get("type") == "merge_queue"), None)


def queue_refusals(ruleset, classic, app_id, line, default_branch=None):
    """The fields of one merge queue ruleset that differ from what the judge's soundness needs,
    each a phrase naming the field, and the form of its reach read: (wrong, form), `wrong` empty
    when the ruleset holds."""
    wrong = []
    if ruleset.get("target") != "branch":
        wrong.append(f"target {clean(repr(ruleset.get('target')), 40)} (must be 'branch')")
    if ruleset.get("enforcement") != "active":
        wrong.append(f"enforcement {clean(repr(ruleset.get('enforcement')), 40)} (must be 'active')")
    form, unread = reach(ruleset, line, default_branch)
    if unread is not None:
        wrong.append(unread)
    rules = [r for r in ruleset.get("rules") or [] if isinstance(r, dict)]
    queue = next((r.get("parameters") or {} for r in rules if r.get("type") == "merge_queue"), None)
    if queue is None:
        wrong.append("no merge_queue rule")
    else:
        if queue.get("merge_method") not in QUEUE_METHODS:
            wrong.append(f"merge_queue.merge_method {clean(repr(queue.get('merge_method')), 40)} (must be {QUEUE_METHOD_WORDS})")
        if queue.get("grouping_strategy") != QUEUE_GROUPING:
            wrong.append(f"merge_queue.grouping_strategy {clean(repr(queue.get('grouping_strategy')), 40)} "
                         f"(must be {QUEUE_GROUPING!r})")
    status = next((r.get("parameters") or {} for r in rules if r.get("type") == "required_status_checks"), None)
    found = checks_of(status.get("required_status_checks"), "integration_id") if status is not None else None
    if found is None:
        wrong.append("no required_status_checks rule that reads")
    else:
        if (CHECK_NAME, app_id) not in found:
            wrong.append(f"required_status_checks lacks {{{CHECK_NAME}, {app_id}}}")
        if classic is not None and found != classic:
            missing = sorted(f"{c}@{i}" for c, i in classic - found)
            extra = sorted(f"{c}@{i}" for c, i in found - classic)
            wrong.append("required_status_checks differ from the classic protection's"
                         + (f": missing {clean(', '.join(missing), 300)}" if missing else "")
                         + (f"; not in the classic protection {clean(', '.join(extra), 300)}" if extra else ""))
    bypass = ruleset.get("bypass_actors")
    if not isinstance(bypass, list):
        wrong.append("bypass_actors not read")
    elif bypass:
        actors = ", ".join(f"{clean(a.get('actor_type'), 40)} {clean(a.get('actor_id'), 20)}" for a in bypass if isinstance(a, dict))
        wrong.append(f"bypass_actors {clean(actors, 200) or len(bypass)} (must be none)")
    return wrong, form


def ground_lines(gh, repository, app_id, line=MAIN):
    """What the judge's soundness rests on, read by GETs: (lines, holds). The classic protection's
    `strict` is reported; the merge queue ruleset on the line is verified field by field, and any
    difference is a refusal naming the field. A read that fails is a refusal too."""
    out = []
    classic = None
    try:
        protection = gh.get(f"repos/{repository}/branches/{line}/protection/required_status_checks")
        if not isinstance(protection, dict):
            raise GitHubError(0, "the answer is no object")
        classic = checks_of(protection.get("checks"), "app_id")
        strict = protection.get("strict")
        strict = str(strict).lower() if isinstance(strict, bool) else "not read"
        out.append(f"classic protection of {line}: strict {strict} (reported; the judge's soundness rests on "
                   "the merge queue ruleset, not on this flag)")
    except GitHubError as error:
        out.append(f"classic protection of {line}: not read ({clean(error, LINE_LIMIT)})")
    head = f"merge queue of {line}"
    try:
        # the default branch, read for a ruleset whose reach is `~DEFAULT_BRANCH` (None when it does not read)
        found = gh.get(f"repos/{repository}")
        default_branch = found.get("default_branch") if isinstance(found, dict) else None
    except GitHubError:
        default_branch = None
    if classic is None:
        return out + [f"{head}: REFUSED: the classic protection's required checks do not read, so the "
                      "ruleset's cannot be compared with them"], False
    try:
        listed = gh.get(f"repos/{repository}/rulesets?per_page=100")
        if not isinstance(listed, list):
            raise GitHubError(0, "the answer is no list")
        candidates = []
        for entry in listed:
            if not isinstance(entry, dict) or entry.get("target") != "branch" or type(entry.get("id")) is not int:  # pylint: disable=unidiomatic-typecheck
                continue
            ruleset = gh.get(f"repos/{repository}/rulesets/{entry['id']}")
            if not isinstance(ruleset, dict):
                raise GitHubError(0, f"ruleset {entry['id']}: the answer is no object")
            if any(isinstance(r, dict) and r.get("type") == "merge_queue" for r in ruleset.get("rules") or []):
                candidates.append(ruleset)
    except GitHubError as error:
        return out + [f"{head}: REFUSED: the rulesets do not read ({clean(error, LINE_LIMIT)})"], False
    if not candidates:
        return out + [f"{head}: REFUSED: absent (no ruleset of {repository} requires a merge queue)"], False
    judged = [(r, *queue_refusals(r, classic, app_id, line, default_branch)) for r in candidates]
    for ruleset, wrong, form in judged:
        if not wrong:
            out.append(f"{head}: holds: ruleset {ruleset.get('id')} {clean(repr(ruleset.get('name')), 100)} active on "
                       f"refs/heads/{line} by its include {form}, {queue_method_of(ruleset)} {QUEUE_GROUPING}, the classic protection's {len(classic)} "
                       "checks, no bypass actor: the judge's soundness rests on it")
            return out, True
    for ruleset, wrong, _ in judged:
        out.append(f"{head}: REFUSED: ruleset {ruleset.get('id')} {clean(repr(ruleset.get('name')), 100)}: "
                   + "; ".join(wrong))
    return out, False


def judging(gh, repository):
    """The titles of the trampoline's runs not yet completed (queued, waiting or in progress):
    `sibling-judge <head>` for an event's judgement, `sibling-judge of run <id>` for a re-judge
    (the trampoline's `run-name:`)."""
    listing = gh.get(f"repos/{repository}/actions/workflows/sibling-judge.yml/runs?per_page=100")
    return {r.get("display_title") for r in listing.get("workflow_runs") or []
            if isinstance(r, dict) and r.get("status") != "completed"}


def command_sweep(args, gh=None):
    gh = gh or GitHub()
    repository = args.repository
    try:
        the_line = MAIN
        pulls = gh.get(f"repos/{repository}/pulls?state=open&base={the_line}&per_page=100")
        pulls = list(pulls if isinstance(pulls, list) else [])
        running = judging(gh, repository)
        for pr in sorted(pulls, key=lambda p: p.get("number") or 0):
            number = pr.get("number")
            head = (pr.get("head") or {}).get("sha")
            branch = clean((pr.get("head") or {}).get("ref") or "", 200)
            repo = (pr.get("head") or {}).get("repo") or {}
            if repo.get("full_name") != repository:
                print(f"#{number} {head}: a fork's head; act: push the branch to {repository} and open the pull request from it")
                continue
            detail = gh.get(f"repos/{repository}/pulls/{number}")
            listing = gh.get(f"repos/{repository}/actions/workflows/sibling-run.yml/runs?head_sha={head}&per_page=100")
            every = [r for r in listing.get("workflow_runs") or [] if isinstance(r, dict)]
            # a stage R run of the pull request: its path, its event (GitHub's failed `push` run of a
            # workflow file that does not parse is none) and this repository's head
            stage_r = [r for r in every if is_stage_r(r, repo.get("id"))]
            newest = max(stage_r, key=lambda r: r.get("id") or 0) if stage_r else None
            check = newest_check(gh, repository, head, args.app_id)
            lost = not_judged_title(check) if check is not None else None
            stands = check is not None and lost is None
            ids = {f"sibling-judge of run {r.get('id')}" for r in stage_r}
            judged_now = f"sibling-judge {head}" in running or bool(ids & running)
            if newest is None:
                run_text = "no stage R run"
            elif newest.get("status") != "completed":
                run_text = f"run {newest.get('id')} {newest.get('status')}"
            else:
                run_text = f"run {newest.get('id')} {newest.get('conclusion')}"
            if lost is not None:
                # a NOT JUDGED failure is no verdict: named, with the act of a head with no check
                state = f"{NOT_JUDGED} ({clean(lost, 240)})" + (", judge in progress" if judged_now else "")
            else:
                state = "stands" if stands else ("judge in progress" if judged_now else "absent")
            line = f"#{number} {head}: {run_text}; check {state}"
            redrive = f"gh workflow run sibling-run.yml --repo {repository} --ref {shlex.quote(branch)}"
            if detail.get("mergeable_state") == "dirty":
                print(f"{line}; act: rebase on {the_line} (a conflict)")
            elif stands or judged_now:
                print(line)
            elif newest is None and every:
                # GitHub's run of a workflow file it could not parse (event `push`, failed at once):
                # no stage R run exists, a re-judge of that run is silent (its event is not stage
                # R's) and a dispatch of a file that does not parse is refused; a push that fixes
                # `sibling-run.yml` starts stage R
                failed = max(every, key=lambda r: r.get("id") or 0)
                print(f"{line} (run {failed.get('id')} {clean(str(failed.get('event')), 40)} "
                      f"{clean(str(failed.get('conclusion')), 40)} is no stage R run: {RUN_WORKFLOW} at the head does not parse); "
                      f"act: push a commit to {shlex.quote(branch)} whose {RUN_WORKFLOW} parses (the push starts stage R)")
            elif newest is None:
                print(f"{line}; act: {redrive}")
            elif newest.get("status") != "completed":
                print(f"{line}; act: once it completes, gh workflow run sibling-judge.yml --repo {repository} --ref main -f run_id={newest.get('id')}")
            else:
                print(f"{line}; act: gh workflow run sibling-judge.yml --repo {repository} --ref main -f run_id={newest.get('id')}")
    except GitHubError as error:
        print(f"sibling_judge: the sweep could not read ({error})", file=sys.stderr)
        return 1
    recorder = Recorder(gh)
    lines, holds = ground_lines(recorder, repository, args.app_id)
    for line in lines:
        print(line)
    if args.record:
        try:
            Path(args.record).write_text(json.dumps(recorder.answers, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        except OSError as error:
            print(f"sibling_judge: the record could not be written ({type(error).__name__})", file=sys.stderr)
            return 1
    print(environment_line(gh, repository))
    return 0 if holds else 1


def parser():
    top = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = top.add_subparsers(dest="command", required=True)
    j = sub.add_parser("judge", help="judge a stage R run (no key); --dry-run a local artifact")
    j.add_argument("--run-id", type=int)
    j.add_argument("--attempt", type=int, help="the event's attempt (the run's latest when absent)")
    j.add_argument("--repository")
    j.add_argument("--repository-id", type=int)
    j.add_argument("--workflow-sha", help="github.workflow_sha: the trampoline's commit on main")
    j.add_argument("--judge", default=".", help="the line's checkout, holding the git objects")
    j.add_argument("--sibling-url", default=SIBLING_URL)
    j.add_argument("--sibling", help="a local sibling repository (a dry run)")
    j.add_argument("--temp", default=os.environ.get("RUNNER_TEMP"))
    j.add_argument("--output", default=os.environ.get("GITHUB_OUTPUT"))
    j.add_argument("--dry-run", action="store_true")
    j.add_argument("--artifact", help="a dry run's artifact zip or raw tree")
    j.add_argument("--head", help="a dry run's head commit")
    j.add_argument("--beta", help="a dry run's commit of the judge's line, `main` "
                                 "(the name is older than the line; default: the judge checkout's HEAD)")
    j.add_argument("--pull-request", help="a dry run's pull request number, compared with the stamp's")
    j.add_argument("--offline", action="store_true", help="a dry run asks GitHub nothing (the pin's place unmade)")
    j.add_argument("--wait", type=int, default=WAIT_SECONDS,
                   help="seconds to wait for a newer stage R run of the head still running")
    r = sub.add_parser("report", help="post the check run once, completed")
    r.add_argument("--run-id", type=int, required=True)
    r.add_argument("--attempt", type=int)
    r.add_argument("--repository", required=True)
    r.add_argument("--repository-id", type=int, required=True)
    r.add_argument("--app-id", type=int, required=True)
    r.add_argument("--judge-result", required=True, help="needs.judge.result")
    r.add_argument("--details-url")
    o = sub.add_parser("owed", help="whether a check is owed for a run (no key): owed=yes or owed=no")
    o.add_argument("--run-id", type=int, required=True)
    o.add_argument("--repository", required=True)
    o.add_argument("--repository-id", type=int, required=True)
    o.add_argument("--output", default=os.environ.get("GITHUB_OUTPUT"))
    s = sub.add_parser("sweep", help="every open pull request owed a check (into the line) and the act for each gap")
    s.add_argument("--repository", default="Calhooon/bsv-rs")
    s.add_argument("--app-id", type=int, required=True)
    s.add_argument("--record", help="write the GET answers of the repository, ruleset and protection reads to this file "
                                    "(a test's fixture, made by the script from the reads)")
    m = sub.add_parser("members", help="the artifact's allowlist")
    m.add_argument("--required", action="store_true")
    p = sub.add_parser("pack", help="zip a raw tree's allowlisted files")
    p.add_argument("--out", required=True)
    p.add_argument("--zip", required=True)
    return top


def main(argv=None, gh=None, env=None):
    try:
        args = parser().parse_args(argv)
    except SystemExit as exit_:
        return 1 if exit_.code else 0
    if args.command == "judge":
        if args.dry_run and gh is None and not args.offline:
            gh = GitHub()
        return command_judge(args, gh)
    if args.command == "report":
        return command_report(args, gh, env)
    if args.command == "owed":
        return command_owed(args, gh)
    if args.command == "sweep":
        return command_sweep(args, gh)
    if args.command == "members":
        required, optional = members()
        print("\n".join(required if args.required else required + optional))
        return 0
    try:
        pack(args.out, args.zip)
    except sh.Stop as stop:
        print(f"sibling_judge: {stop}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
