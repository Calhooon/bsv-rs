#!/usr/bin/env python3
"""Check every equivalence entry of `.cargo/mutants.d/` against the mutant list (#663).

The entries live one file a measured source: `.cargo/mutants.d/<source-stem>.toml` holds
the `exclude_re` entries of one source and nothing else, its stem the source's path under
`src/` less `.rs` with `-` for `/` (`src/script/spend/push.rs` is `script-spend-push.toml`),
so two changes to two sources never edit one file. `.cargo/mutants.toml` keeps the tool's
other settings and no entry. cargo-mutants reads one file, so this script assembles it:
`--assemble` writes the settings and every entry to a scratch file and prints its path, for
the tool's own `--config`:

    cargo mutants --config "$(python3 -B .github/scripts/mutants_entries.py --assemble)" \
        --file src/script/chunk.rs

The nightly's run (`nightly_mutants.py`) passes the same assembled file. A tree with no
`.cargo/mutants.d` (one older than the folder) is read as it was: the entries of
`.cargo/mutants.toml`.

An `exclude_re` entry names one mutant by its file, line, column and text. A
line shift leaves it naming a line that holds no such mutant: it excludes
nothing, the equivalent mutant runs at its new line and survives, and the file
reads below its true figure. This check lists the mutants of every file the
entries name (`cargo mutants --list --file <file> --no-config`, a listing from
the source, nothing built) and asserts that each entry matches exactly one
listed mutant. A miss prints the entry and its re-point: the listed mutants of
the same text at the same column (else at any column) that no other entry
holds; when the stale entries of one text and the free candidates are as many,
they pair in line order (a shift keeps their order), else every candidate is
printed and none is chosen. A double match prints every line it matches. Two listed
lines of one text are one mutant: a source compiled under two module paths (a `#[path]`
module declared twice, under two `cfg`s) is listed once a path, each line naming the same
edit at the same place, which one entry excludes in every listing the tool makes.

The folder's form is checked with them: an entry in `.cargo/mutants.toml`, a
file of the folder that is no `<source-stem>.toml`, a file holding no entry (remove it
with its last entry), a key other than `exclude_re`, and an entry in another source's
file are each refused, the message naming the file the entry belongs in.

`--fix` rewrites each stale entry whose re-point is unique, and the
`<line>:<column>` it names in the comment block above it, for the captain's
hand use; CI never passes it. Exit status: 0 every entry holds, 1 an entry is
stale or ambiguous, 2 the configuration or the listing could not be read.

The cargo-mutants version is the nightly's (`CARGO_MUTANTS_VERSION` in
`.github/workflows/nightly.yml`); when that variable is set the listing tool
must report it.
"""

import argparse
from collections import defaultdict
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

# The modules beside this file are found in its own folder, searched ahead of every other,
# also under `python3 -I`, which leaves a script's folder off the import path. That folder is
# trusted: it is the checkout this script was fetched in and run from, never a tree it is
# pointed at to read or measure.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cli_paths  # noqa: E402


CONFIG = Path(".cargo/mutants.toml")
STEM = re.compile(r"[a-z0-9_]+(?:-[a-z0-9_]+)*")
ENTRY = re.compile(r"^\^(?P<path>(?:[a-z0-9_]+/)+[a-z0-9_]+)\\\.rs:(?P<line>\d+):(?P<col>\d+): (?P<text>.*)\$$")
LISTED = re.compile(r"^(?P<file>\S+\.rs):(?P<line>\d+):(?P<col>\d+): (?P<text>.*)$")


class Entry:
    """One `exclude_re` pattern, read into the mutant it names."""

    def __init__(self, pattern):
        self.pattern = pattern
        match = ENTRY.match(pattern)
        if not match:
            raise ValueError(f"not an anchored `^<file>\\.rs:<line>:<col>: <text>$` entry: {pattern}")
        self.file = match.group("path") + ".rs"
        self.line = int(match.group("line"))
        self.col = int(match.group("col"))
        self.text = re.compile(match.group("text"))
        self.regex = re.compile(pattern)

    def same_text(self, listed):
        """The listed mutants of this entry's file whose text is the entry's."""
        return [m for m in listed if m.file == self.file and self.text.fullmatch(m.text)]


class Listed:
    """One line of `cargo mutants --list`."""

    def __init__(self, raw):
        self.raw = raw
        match = LISTED.match(raw)
        if not match:
            raise ValueError(f"not a mutant listing line: {raw}")
        self.file = match.group("file")
        self.line = int(match.group("line"))
        self.col = int(match.group("col"))
        self.text = match.group("text")


def entries_of(text, origin=None):
    """The configuration's `exclude_re` entries, in order; `origin` the file that holds them."""
    entries = [Entry(p) for p in tomllib.loads(text).get("exclude_re", [])]
    for entry in entries:
        entry.origin = origin
    return entries


def entries_dir(config=CONFIG):
    """The folder of the entries beside a settings file: `.cargo/mutants.d`."""
    return Path(config).with_suffix(".d")


def stem_of(source):
    """The entries file's stem for a source: `src/script/spend/push.rs` is `script-spend-push`.

    None for a path outside `src/` (no measured source is). A path component holds no
    `-`, so two sources never share a stem."""
    parts = Path(source).with_suffix("").parts
    if len(parts) < 2 or parts[0] != "src" or Path(source).suffix != ".rs":
        return None
    return "-".join(parts[1:])


def toml_string(pattern):
    """One entry as a TOML string: a literal string where the pattern allows one."""
    if "'" not in pattern and "\n" not in pattern:
        return f"'{pattern}'"
    if "'''" not in pattern and not pattern.endswith("'") and "\n" not in pattern:
        return f"'''{pattern}'''"
    escaped = pattern.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'"{escaped}"'


def assembled(settings, files):
    """The one configuration the tool reads: the settings' text, then every entry.

    `settings` is `.cargo/mutants.toml`'s text (None when the tree has none) and `files`
    the folder's files, name to text, or None for a tree with no folder, whose settings
    file is returned as it stands (its own entries, the form before the folder). The
    entries follow in the order of the files' names, each as its file holds it; the tool
    reads `exclude_re` as a set, so the order decides nothing. ValueError names a file
    this cannot assemble faithfully."""
    settings = settings or ""
    if files is None:
        return settings
    if "exclude_re" in tomllib.loads(settings):
        raise ValueError(f"{CONFIG} holds `exclude_re` beside {entries_dir()}: an entry "
                         "lives in the folder, one file a source")
    lines = [settings.rstrip("\n"), ""] if settings.strip() else []
    lines.append("exclude_re = [")
    for name in sorted(files):
        held = tomllib.loads(files[name])
        if set(held) - {"exclude_re"}:
            raise ValueError(f"{entries_dir() / name} holds a key other than `exclude_re`: "
                             f"{', '.join(sorted(set(held) - {'exclude_re'}))}")
        lines.append(f"  # {entries_dir() / name}")
        lines.extend(f"  {toml_string(pattern)}," for pattern in held.get("exclude_re", []))
    lines.append("]")
    text = "\n".join(lines) + "\n"
    want = [p for name in sorted(files) for p in tomllib.loads(files[name]).get("exclude_re", [])]
    if tomllib.loads(text).get("exclude_re") != want:
        raise ValueError("the assembled configuration does not read back as the folder's entries "
                         f"(a table in {CONFIG} would take the array as its own key)")
    return text


def tree_files(config=CONFIG):
    """A tree's settings text and its folder's files (`assembled`'s two arguments)."""
    config = Path(config)
    settings = config.read_text() if config.exists() else None
    folder = entries_dir(config)
    if not folder.is_dir():
        return settings, None
    return settings, {p.name: p.read_text() for p in sorted(folder.iterdir())
                      if p.is_file() and p.suffix == ".toml"}


def assembled_text(config=CONFIG):
    """The tree's assembled configuration."""
    return assembled(*tree_files(config))


def write_assembled(config=CONFIG, dest=None):
    """The assembled configuration written to `dest`, or to a scratch file named by its
    digest (so a second call writes the same file), and that file's absolute path."""
    text = assembled_text(config)
    if dest is None:
        digest = hashlib.sha256(text.encode()).hexdigest()[:16]
        dest = Path(tempfile.gettempdir()) / f"cargo-mutants-assembled-{digest}.toml"
    dest = Path(dest).resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Written whole or not at all: two runs on one host may assemble the same file at once.
    partial = dest.with_name(f"{dest.name}.{os.getpid()}.partial")
    partial.write_text(text)
    os.replace(partial, dest)
    return dest


def read_tree(config=CONFIG):
    """The tree's entries with the file each lives in, and the faults of the folder's form.

    Returns (sources, entries, faults): `sources` maps each file read to its text (the
    ones `--fix` may rewrite), `faults` the lines the gate prints and fails on."""
    config = Path(config)
    folder = entries_dir(config)
    if not folder.is_dir():
        text = config.read_text()
        return {config: text}, entries_of(text, config), []
    sources, entries, faults = {}, [], []
    if config.exists() and "exclude_re" in tomllib.loads(config.read_text()):
        faults.append(f"ENTRIES in {config}: an entry lives in {folder}/<source-stem>.toml, "
                      "one file a source")
    for path in sorted(folder.iterdir()):
        if not path.is_file() or path.suffix != ".toml" or not STEM.fullmatch(path.stem):
            faults.append(f"STRAY path in {folder}: {path.name} is no <source-stem>.toml")
            continue
        text = path.read_text()
        held = tomllib.loads(text)
        other = sorted(set(held) - {"exclude_re"})
        if other:
            faults.append(f"SETTING in {path}: {', '.join(other)} (a setting lives in {config})")
        found = entries_of(text, path)
        if not found:
            faults.append(f"EMPTY file: {path} holds no entry (remove it with its last entry)")
        for entry in found:
            stem = stem_of(entry.file)
            if stem != path.stem:
                home = f"{folder}/{stem}.toml" if stem else "no file: it names no source under src/"
                faults.append(f"WRONG FILE entry in {path}: {entry.pattern}\n  belongs in {home}")
        sources[path] = text
        entries.extend(found)
    return sources, entries, faults


def cargo_listing(file):
    """The mutants cargo-mutants lists for one file, nothing built."""
    # Plain lines whatever the job's environment: ci.yml sets CARGO_TERM_COLOR=always, which
    # cargo-mutants reads as `--colors` and styles every listed line; NO_COLOR outranks it and
    # CLICOLOR_FORCE (cargo-mutants 27.1.0 src/options.rs:257-268).
    env = {**os.environ, "NO_COLOR": "1"}
    want = os.environ.get("CARGO_MUTANTS_VERSION")
    if want:
        have = subprocess.run(["cargo", "mutants", "--version"], check=True,
                              capture_output=True, text=True, env=env).stdout.split()
        if have[-1:] != [want]:
            raise RuntimeError(f"cargo-mutants {' '.join(have[1:])} is not the nightly's {want}")
    out = subprocess.run(["cargo", "mutants", "--list", "--file", file, "--no-config",
                          "--colors=never"],
                         check=True, capture_output=True, text=True, env=env).stdout
    return [line for line in out.splitlines() if line.strip()]


def check(entries, listing):
    """Each entry judged: (entry, matched lines, candidates, re-point or None)."""
    # A line listed twice is one edit at one place (a source reached by two module paths).
    listed = [Listed(raw) for raw in dict.fromkeys(listing)]
    matched = {id(e): [m for m in listed if e.regex.search(m.raw)] for e in entries}
    held = {m.raw for ms in matched.values() if len(ms) == 1 for m in ms}
    stale = [e for e in entries if not matched[id(e)]]
    candidates = {}
    groups = defaultdict(list)
    for entry in stale:
        free = [m for m in entry.same_text(listed) if m.raw not in held]
        same_col = [m for m in free if m.col == entry.col]
        candidates[id(entry)] = same_col or free
        key = (entry.file, entry.text.pattern, entry.col if same_col else None)
        groups[key].append(entry)
    repoint = {}
    for group in groups.values():
        pool = candidates[id(group[0])]
        if len(pool) == len(group):
            group.sort(key=lambda e: e.line)
            for entry, target in zip(group, sorted(pool, key=lambda m: m.line)):
                repoint[id(entry)] = target
    return [(e, matched[id(e)], candidates.get(id(e), []), repoint.get(id(e))) for e in entries]


def report(verdicts, out=sys.stdout):
    """Print each failing entry; the count of failures."""
    failures = 0
    seen = defaultdict(int)
    for entry, matched, candidates, target in verdicts:
        seen[entry.pattern] += 1
        if seen[entry.pattern] == 2:
            failures += 1
            print(f"DUPLICATE entry: {entry.pattern}", file=out)
        if len(matched) == 1:
            continue
        failures += 1
        if len(matched) > 1:
            print(f"DOUBLE match ({len(matched)} mutants): {entry.pattern}", file=out)
            for m in matched:
                print(f"  matches: {m.raw}", file=out)
            continue
        print(f"STALE entry (no listed mutant): {entry.pattern}", file=out)
        if target is not None:
            print(f"  re-point to {target.line}:{target.col}: {target.raw}", file=out)
        elif candidates:
            print(f"  no unique re-point; {len(candidates)} candidates:", file=out)
            for m in candidates:
                print(f"  candidate: {m.raw}", file=out)
        else:
            print(f"  no listed mutant of {entry.file} carries this text", file=out)
    return failures


def fix(text, verdicts):
    """The configuration with every uniquely re-pointed entry and its comment rewritten."""
    lines = text.split("\n")
    moves = {}
    for entry, matched, _, target in verdicts:
        if matched or target is None:
            continue
        old = f"{entry.line}:{entry.col}"
        new = f"{target.line}:{target.col}"
        for quote in ("'''", "'"):
            literal = f"{quote}{entry.pattern}{quote}"
            at = next((i for i, line in enumerate(lines) if line.strip().rstrip(",") == literal), None)
            if at is not None:
                break
        if at is None:
            continue
        lines[at] = lines[at].replace(f"\\.rs:{old}:", f"\\.rs:{new}:", 1)
        start = at
        while start > 0 and lines[start - 1].lstrip().startswith("'"):
            start -= 1
        comment = start
        while comment > 0 and lines[comment - 1].lstrip().startswith("#"):
            comment -= 1
        block = (comment, start)
        if moves.setdefault(block, {}).setdefault(old, new) != new:
            moves[block][old] = None  # one old position, two new ones: the comment is left
    for (begin, end), mapping in moves.items():
        mapping = {o: n for o, n in mapping.items() if n is not None and o != n}
        if not mapping:
            continue
        token = re.compile(r"(?<![\d.])(" + "|".join(re.escape(o) for o in mapping) + r")(?![\d])")
        for i in range(begin, end):
            lines[i] = token.sub(lambda m: mapping[m.group(1)], lines[i])
    return "\n".join(lines)


def main(argv=None, listing_of=cargo_listing, out=sys.stdout):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--config", type=cli_paths.output_path, default=CONFIG,
                        help="the settings file; the entries are read from the folder beside "
                             "it (`mutants.d`), or from it when there is no folder")
    parser.add_argument("--fix", action="store_true",
                        help="rewrite each stale entry whose re-point is unique (by hand, never in CI)")
    parser.add_argument("--assemble", nargs="?", const="", metavar="FILE", type=cli_paths.output_text,
                        help="write the one configuration cargo-mutants reads (the settings and "
                             "every entry) to FILE, or to a scratch file, print its path and "
                             "check nothing: `cargo mutants --config \"$(... --assemble)\"`")
    args = parser.parse_args(argv)
    if args.assemble is not None:
        try:
            print(write_assembled(args.config, args.assemble or None), file=out)
        except (OSError, ValueError, tomllib.TOMLDecodeError) as err:
            print(f"FAIL mutants-entries: {err}", file=out)
            return 2
        return 0
    try:
        sources, entries, faults = read_tree(args.config)
        listing = []
        for file in sorted({e.file for e in entries}):
            listing.extend(listing_of(file))
        verdicts = check(entries, listing)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, tomllib.TOMLDecodeError) as err:
        print(f"FAIL mutants-entries: {err}", file=out)
        return 2
    for fault in faults:
        print(fault, file=out)
    failures = report(verdicts, out)
    files = len({e.file for e in entries})
    if args.fix and failures:
        for path, text in sources.items():
            fixed = fix(text, [v for v in verdicts if v[0].origin == path])
            if fixed != text:
                path.write_text(fixed)
                print(f"rewrote {path}; run again to check it", file=out)
    if faults:
        print(f"FAIL mutants-entries: {len(faults)} faults of form in "
              f"{entries_dir(args.config)}: one file a source, each holding its entries alone",
              file=out)
    if failures:
        print(f"FAIL mutants-entries: {failures} of {len(entries)} entries do not name exactly "
              f"one listed mutant ({files} files listed)", file=out)
    if failures or faults:
        return 1
    print(f"PASS mutants-entries: {len(entries)} entries, each one listed mutant "
          f"({files} files, {len(dict.fromkeys(listing))} mutants listed)", file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
