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

An entries file holds its entries in one of two forms. The POSITION form is an
`exclude_re` array of those patterns. The KEY form names each mutant by what it is, not
by where it stands, so a landing that only moves lines leaves its file as it was: an
`[[entry]]` table each, `text` (the mutation text as listed), `line_sha` (the SHA-256 of
the trimmed source line the mutant sits on, its first sixteen hex digits) and, only where
the same text sits on lines of the same text more than once in the source, `nth` and `of`
(which of how many, in the order of line and column). A key resolves to the listed
mutants of its file with its text whose line hashes to its `line_sha`: exactly one, or
exactly `of` of them and the `nth`. `--assemble` resolves every key against the listing
into its exact pattern, so the file the tool reads holds one exact pattern an entry in
either form. The check refuses a key that resolves to no mutant (its line changed, its
function is gone), one that resolves to several with no `nth`, an `of` that is not the
count found, two keys of one mutant and a file that mixes the two forms. A key's file
is its entries file's source (`script-spend-push.toml` is `src/script/spend/push.rs`).
`--rekey FILE...` writes a position-form file in the key form and `--positions FILE...`
writes it back, each only when every entry of the file names exactly one listed mutant,
and each keeping the comment block above every entry.

The folder's form is checked with them: an entry in `.cargo/mutants.toml`, a
file of the folder that is no `<source-stem>.toml`, a file holding no entry (remove it
with its last entry), a key other than `exclude_re`, and an entry in another source's
file are each refused, the message naming the file the entry belongs in.

`--fix` rewrites each stale entry whose re-point is unique, and the
`<line>:<column>` it names in the comment block above it, for the captain's
hand use; CI never passes it (a key is never stale by a shift, and is never rewritten
by it). Exit status: 0 every entry holds, 1 an entry is stale or ambiguous (or a file
`--rekey` or `--positions` was given cannot be converted, and none is written), 2 the
configuration or the listing could not be read.

The cargo-mutants version is the nightly's (`CARGO_MUTANTS_VERSION` in
`.github/workflows/nightly.yml`); when that variable is set the listing tool
must report it.
"""

import argparse
from collections import defaultdict
import hashlib
import io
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
KEY_TABLE = "entry"
KEY_FIELDS = ("text", "line_sha", "nth", "of")
LINE_SHA = re.compile(r"[0-9a-f]{16}")
# Every character `re` reads as an operator: a pattern escapes each in a mutant's text.
SPECIAL = re.compile(r"([.^$|?*+()\[\]{}\\])")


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


def line_sha(line):
    """A source line's key: the SHA-256 of its trimmed text, its first sixteen hex digits."""
    return hashlib.sha256(line.strip().encode()).hexdigest()[:16]


def source_of_stem(stem):
    """The source an entries file's stem names: `script-spend-push` is
    `src/script/spend/push.rs` (`stem_of` read back: a path component holds no `-`)."""
    return f"src/{stem.replace('-', '/')}.rs"


def pattern_of(mutant):
    """The one exact `exclude_re` pattern of a listed mutant: its file, line, column and
    text, each operator of the text escaped."""
    text = SPECIAL.sub(r"\\\1", mutant.text)
    return f"^{mutant.file[:-len('.rs')]}\\.rs:{mutant.line}:{mutant.col}: {text}$"


class Key:
    """One `[[entry]]` of the key form: a mutant named by its text, the text of its line
    and, for one of several, which of how many."""

    def __init__(self, table, origin, index):
        where = f"{origin}: entry {index}"
        if not isinstance(table, dict):
            raise ValueError(f"{where} is no table")
        other = sorted(set(table) - set(KEY_FIELDS))
        if other:
            raise ValueError(f"{where} holds {', '.join(other)}: a key is `text`, `line_sha` "
                             "and, for one of several, `nth` and `of`")
        text, sha, nth, of = (table.get(field) for field in KEY_FIELDS)
        if not isinstance(text, str) or not text.strip() or "\n" in text:
            raise ValueError(f"{where}: `text` is no mutant's text: {text!r}")
        if not isinstance(sha, str) or not LINE_SHA.fullmatch(sha):
            raise ValueError(f"{where}: `line_sha` is no sixteen lowercase hex digits: {sha!r}")
        if (nth is None) != (of is None):
            raise ValueError(f"{where}: `nth` and `of` are given together or not at all")
        if of is not None and not (type(nth) is int and type(of) is int and of >= 2
                                   and 1 <= nth <= of):
            raise ValueError(f"{where}: `nth = {nth!r}` of `of = {of!r}` is no one of two or more")
        self.text, self.line_sha, self.nth, self.of = text, sha, nth, of
        self.origin = origin
        self.file = source_of_stem(Path(origin).stem)
        self.label = f"text = {text!r}, line_sha = {sha}" + (
            f", nth = {nth} of {of}" if of is not None else "")


def keys_of(text, origin):
    """An entries file's keys, in order; `origin` the file that holds them."""
    tables = tomllib.loads(text).get(KEY_TABLE, [])
    if not isinstance(tables, list):
        raise ValueError(f"{origin}: `{KEY_TABLE}` is no array of tables (`[[{KEY_TABLE}]]`)")
    return [Key(table, origin, index) for index, table in enumerate(tables, 1)]


def sited(listing, source_of, files):
    """The listed mutants of `files`, each once (a line listed twice is one mutant, as
    `check` reads it), each as (mutant, its line's key, its line's trimmed text);
    `source_of(file)` is a source's text, read for those files alone. A line past the
    source's end has neither."""
    lines = {}
    sites = []
    for mutant in (Listed(raw) for raw in dict.fromkeys(listing)):
        if mutant.file not in files:
            continue
        if mutant.file not in lines:
            lines[mutant.file] = source_of(mutant.file).split("\n")
        held = lines[mutant.file]
        line = held[mutant.line - 1].strip() if 0 < mutant.line <= len(held) else None
        sites.append((mutant, None if line is None else line_sha(line), line))
    return sites


def same_site(sites, mutant_file, text, sha):
    """The listed mutants of one file and text on lines of one key, in the order of line
    and column: the mutants one key with no `nth` chooses among."""
    return sorted((m for m, s, _ in sites if m.file == mutant_file and m.text == text
                   and s == sha), key=lambda m: (m.line, m.col))


def resolve(keys, listing, source_of):
    """Each key judged against the listing: (key, the mutant it names or None, the listed
    mutants of its file and text each with its line's key and text, fault or None)."""
    sites = sited(listing, source_of, {key.file for key in keys})
    verdicts = []
    for key in keys:
        same = [site for site in sites if site[0].file == key.file and site[0].text == key.text]
        found = same_site(sites, key.file, key.text, key.line_sha)
        target, fault = None, None
        if key.of is None and len(found) == 1:
            target = found[0]
        elif key.of is None:
            fault = "AMBIGUOUS key" if found else "UNRESOLVED key"
        elif len(found) != key.of:
            fault = "COUNT of key"
        else:
            target = found[key.nth - 1]
        verdicts.append((key, target, same, fault))
    return verdicts


def report_keys(verdicts, out=sys.stdout):
    """Print each key that names no one listed mutant, and each mutant two keys name; the
    count of failures."""
    failures = 0
    named = defaultdict(list)
    for key, target, same, fault in verdicts:
        if target is not None:
            named[target.raw].append(key)
        if fault is None:
            continue
        failures += 1
        found = sum(1 for _, sha, _ in same if sha == key.line_sha)
        print(f"{fault} in {key.origin}: {key.label}", file=out)
        if fault == "UNRESOLVED key":
            print(f"  no listed mutant of {key.file} has this text on a line of this text "
                  "(the line changed, or the mutant is gone)", file=out)
        elif fault == "AMBIGUOUS key":
            print(f"  {found} listed mutants have this text on lines of this text: name one "
                  f"with `nth` and `of = {found}` (in the order of line and column)", file=out)
        else:
            print(f"  `of = {key.of}` but {found} listed mutants have this text on lines of "
                  "this text", file=out)
        for mutant, sha, line in same:
            print(f"  candidate: {mutant.raw} (line_sha {sha}: {line})", file=out)
    for raw, keys in named.items():
        for key in keys[1:]:
            failures += 1
            print(f"DUPLICATE key in {key.origin}: {key.label}\n  names {raw}, as another "
                  "key does", file=out)
    return failures


def read_source(file):
    """A source's text, read from the tree the listing is made of (the working folder)."""
    return Path(file).read_text()


def key_patterns(name, text, listing_of=None, source_of=None):
    """A key-form file's entries resolved into their exact patterns, in order; ValueError
    names every key that names no one listed mutant."""
    keys = keys_of(text, name)
    listing = (listing_of or cargo_listing)(source_of_stem(Path(name).stem))
    verdicts = resolve(keys, listing, source_of or read_source)
    out = io.StringIO()
    if report_keys(verdicts, out):
        raise ValueError(f"a key of {name} names no one listed mutant:\n{out.getvalue().rstrip()}")
    return [pattern_of(target) for _, target, _, _ in verdicts]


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
    """One entry (or a key's text) as a TOML string: a literal string where it allows one."""
    if "'" not in pattern and "\n" not in pattern:
        return f"'{pattern}'"
    if "'''" not in pattern and not pattern.endswith("'") and "\n" not in pattern:
        return f"'''{pattern}'''"
    escaped = pattern.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'"{escaped}"'


def assembled(settings, files, keyed=None):
    """The one configuration the tool reads: the settings' text, then every entry.

    `settings` is `.cargo/mutants.toml`'s text (None when the tree has none) and `files`
    the folder's files, name to text, or None for a tree with no folder, whose settings
    file is returned as it stands (its own entries, the form before the folder). The
    entries follow in the order of the files' names, each as its file holds it, a key
    resolved into its exact pattern by `keyed(name, text)` (`key_patterns` against the
    tree's listing); the tool reads `exclude_re` as a set, so the order decides nothing.
    ValueError names a file this cannot assemble faithfully: a key-form file when no
    `keyed` is given (a tree read from git has no listing to resolve it against), a key
    that names no one listed mutant, a file of the two forms at once."""
    settings = settings or ""
    if files is None:
        return settings
    if "exclude_re" in tomllib.loads(settings):
        raise ValueError(f"{CONFIG} holds `exclude_re` beside {entries_dir()}: an entry "
                         "lives in the folder, one file a source")
    lines = [settings.rstrip("\n"), ""] if settings.strip() else []
    lines.append("exclude_re = [")
    want = []
    for name in sorted(files):
        held = tomllib.loads(files[name])
        if set(held) - {"exclude_re", KEY_TABLE}:
            raise ValueError(f"{entries_dir() / name} holds a key other than `exclude_re`: "
                             f"{', '.join(sorted(set(held) - {'exclude_re', KEY_TABLE}))} "
                             f"(an entries file holds `exclude_re` or `[[{KEY_TABLE}]]` alone)")
        if KEY_TABLE not in held:
            patterns = held.get("exclude_re", [])
        elif "exclude_re" in held:
            raise ValueError(f"{entries_dir() / name} mixes `exclude_re` patterns and "
                             f"`[[{KEY_TABLE}]]` keys: a file holds its entries in one form")
        elif keyed is None:
            raise ValueError(f"{entries_dir() / name} names its entries by key: assembling it "
                             "needs its source's listing, which a tree read from git has not")
        else:
            patterns = keyed(name, files[name])
        lines.append(f"  # {entries_dir() / name}")
        lines.extend(f"  {toml_string(pattern)}," for pattern in patterns)
        want.extend(patterns)
    lines.append("]")
    text = "\n".join(lines) + "\n"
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


def assembled_text(config=CONFIG, listing_of=None, source_of=None):
    """The tree's assembled configuration, its keys resolved against the tree's listing
    (`cargo_listing` and `read_source` unless given; neither is asked of a tree whose files
    are all in the position form)."""
    return assembled(*tree_files(config),
                     keyed=lambda name, text: key_patterns(name, text, listing_of, source_of))


def write_assembled(config=CONFIG, dest=None, listing_of=None, source_of=None):
    """The assembled configuration written to `dest`, or to a scratch file named by its
    digest (so a second call writes the same file), and that file's absolute path."""
    text = assembled_text(config, listing_of, source_of)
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
    ones `--fix` may rewrite), `entries` holds each file's `Entry`s or `Key`s in order,
    `faults` the lines the gate prints and fails on. ValueError names an entry or a key
    that cannot be read."""
    config = Path(config)
    folder = entries_dir(config)
    if not folder.is_dir():
        text = config.read_text()
        return {config: text}, entries_of(text, config), []
    sources, entries, faults = {}, [], []
    if config.exists() and {"exclude_re", KEY_TABLE} & set(tomllib.loads(config.read_text())):
        faults.append(f"ENTRIES in {config}: an entry lives in {folder}/<source-stem>.toml, "
                      "one file a source")
    for path in sorted(folder.iterdir()):
        if not path.is_file() or path.suffix != ".toml" or not STEM.fullmatch(path.stem):
            faults.append(f"STRAY path in {folder}: {path.name} is no <source-stem>.toml")
            continue
        text = path.read_text()
        held = tomllib.loads(text)
        other = sorted(set(held) - {"exclude_re", KEY_TABLE})
        if other:
            faults.append(f"SETTING in {path}: {', '.join(other)} (a setting lives in {config})")
        if {"exclude_re", KEY_TABLE} <= set(held):
            faults.append(f"MIXED forms in {path}: `exclude_re` patterns and `[[{KEY_TABLE}]]` "
                          "keys; a file holds its entries in one form")
        found = entries_of(text, path) + keys_of(text, path)
        if not found:
            faults.append(f"EMPTY file: {path} holds no entry (remove it with its last entry)")
        for entry in (e for e in found if isinstance(e, Entry)):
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


def array_bounds(lines, origin):
    """The position form's layout, as every file of the folder is written: comments before
    `exclude_re = [`, a comment line (`  #`) or one entry (`  '<pattern>',`) a line, `]`
    and nothing after. The two indexes of the array's first and last line; ValueError
    names a file of another layout, which `--rekey` leaves to a hand."""
    try:
        start, end = lines.index("exclude_re = ["), lines.index("]")
    except ValueError:
        start = end = -1
    if not 0 <= start < end or lines.count("exclude_re = [") != 1 or lines.count("]") != 1:
        raise ValueError(f"{origin}: no one `exclude_re = [` ... `]` array a line apart")
    for line in lines[:start]:
        if line.strip() and not line.startswith("#"):
            raise ValueError(f"{origin}: a line before the array is no comment: {line}")
    for line in lines[start + 1:end]:
        if not (line.startswith("  #") or line.startswith("  '") or line.startswith('  "')):
            raise ValueError(f"{origin}: a line of the array is no `  #` comment and no "
                             f"entry: {line}")
    if any(line.strip() for line in lines[end + 1:]):
        raise ValueError(f"{origin}: a line after the array's `]`")
    return start, end


def converted(path, text, listing, source_of, to_keys):
    """An entries file's text in the other form: the key form from the position form
    (`to_keys`), or back. The comment block above each entry stays, unindented in the key
    form and indented two spaces in the array. ValueError when the file is not in the
    form converted from, or an entry or key of it names no one listed mutant, or the
    text written does not name the same mutants, entry for entry."""
    held = tomllib.loads(text)
    file = source_of_stem(path.stem)
    if to_keys:
        if KEY_TABLE in held or not held.get("exclude_re"):
            raise ValueError(f"{path} is no file of `exclude_re` patterns alone")
        entries = entries_of(text, path)
        for entry in entries:
            if entry.file != file:
                raise ValueError(f"{path}: {entry.pattern} names another source than {file}")
        targets = []
        for entry, matched, _, _ in check(entries, listing):
            if len(matched) != 1:
                raise ValueError(f"{path}: {entry.pattern} names {len(matched)} listed "
                                 "mutants: only an entry the check passes is rekeyed")
            targets.append(matched[0])
    else:
        if "exclude_re" in held or not held.get(KEY_TABLE):
            raise ValueError(f"{path} is no file of `[[{KEY_TABLE}]]` keys alone")
        verdicts = resolve(keys_of(text, path), listing, source_of)
        failed = io.StringIO()
        if report_keys(verdicts, failed):
            raise ValueError(f"{path}: a key names no one listed mutant:\n"
                             f"{failed.getvalue().rstrip()}")
        targets = [target for _, target, _, _ in verdicts]
    lines = text.split("\n")
    written = []
    if to_keys:
        start, end = array_bounds(lines, path)
        while start > 0 and not lines[start - 1].strip():
            start -= 1
        written.extend(lines[:start] + [""] if start else [])
        found = iter(targets)
        sites = sited(listing, source_of, {file})
        for line in lines[start:end]:
            if line.startswith("  #"):
                written.append(line[2:])
            elif line.startswith(("  '", '  "')):
                written.extend(key_lines(next(found), sites) + [""])
        written = "\n".join(written).rstrip("\n") + "\n"
    else:
        first = next((i for i, line in enumerate(lines) if line == f"[[{KEY_TABLE}]]"), None)
        if first is None:
            raise ValueError(f"{path}: no `[[{KEY_TABLE}]]` line")
        head = max((i for i in range(first) if not lines[i].strip()), default=-1) + 1
        written = lines[:head]
        while written and not written[-1].strip():
            written.pop()
        written.append("exclude_re = [")
        found = iter(targets)
        for line in lines[head:]:
            if line.startswith("#"):
                written.append(f"  {line}")
            elif line == f"[[{KEY_TABLE}]]":
                written.append(f"  {toml_string(pattern_of(next(found)))},")
            elif line.strip() and not re.match(r"(text|line_sha|nth|of) = ", line):
                raise ValueError(f"{path}: a line of the keys is no comment, no "
                                 f"`[[{KEY_TABLE}]]` and no field of one: {line}")
        written.append("]")
        written = "\n".join(written) + "\n"
    # What is written names the mutants the file named, entry for entry, or nothing is.
    if to_keys:
        named = [target for _, target, _, _ in resolve(keys_of(written, path), listing, source_of)]
    else:
        named = [matched[0] if len(matched) == 1 else None
                 for _, matched, _, _ in check(entries_of(written, path), listing)]
    if [m and m.raw for m in named] != [m.raw for m in targets]:
        raise ValueError(f"{path}: the text written would not name the same mutants")
    return written


def key_lines(mutant, sites):
    """The lines of one `[[entry]]` naming a listed mutant: its text, its line's key and,
    where its text sits on lines of the same text more than once, which of how many."""
    sha = next(s for m, s, _ in sites if m.raw == mutant.raw)
    if sha is None:
        raise ValueError(f"{mutant.raw}: the listing names a line past the end of {mutant.file}")
    same = [m.raw for m in same_site(sites, mutant.file, mutant.text, sha)]
    lines = [f"[[{KEY_TABLE}]]", f"text = {toml_string(mutant.text)}", f"line_sha = '{sha}'"]
    if len(same) > 1:
        lines += [f"nth = {same.index(mutant.raw) + 1}", f"of = {len(same)}"]
    return lines


def convert(paths, listing_of, source_of, to_keys, out):
    """`--rekey` or `--positions`: every file given converted, or none written."""
    written = {}
    for path in paths:
        if not STEM.fullmatch(path.stem) or path.suffix != ".toml":
            raise ValueError(f"{path} is no <source-stem>.toml")
        written[path] = converted(path, path.read_text(), listing_of(source_of_stem(path.stem)),
                                  source_of, to_keys)
    for path, text in written.items():
        path.write_text(text)
        print(f"wrote {path} in the {'key' if to_keys else 'position'} form", file=out)


def main(argv=None, listing_of=cargo_listing, out=sys.stdout, source_of=read_source):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--config", type=cli_paths.output_path, default=CONFIG,
                        help="the settings file; the entries are read from the folder beside "
                             "it (`mutants.d`), or from it when there is no folder")
    parser.add_argument("--fix", action="store_true",
                        help="rewrite each stale entry whose re-point is unique (by hand, never in CI)")
    parser.add_argument("--assemble", nargs="?", const="", metavar="FILE", type=cli_paths.output_text,
                        help="write the one configuration cargo-mutants reads (the settings and "
                             "every entry) to FILE, or to a scratch file, print its path and "
                             "check nothing but that each key names one listed mutant: "
                             "`cargo mutants --config \"$(... --assemble)\"`")
    forms = parser.add_mutually_exclusive_group()
    forms.add_argument("--rekey", nargs="+", metavar="FILE", type=cli_paths.output_path,
                       help="write each entries file given (position form) in the key form")
    forms.add_argument("--positions", nargs="+", metavar="FILE", type=cli_paths.output_path,
                       help="write each entries file given (key form) in the position form")
    args = parser.parse_args(argv)
    unread = (OSError, ValueError, RuntimeError, subprocess.CalledProcessError,
              tomllib.TOMLDecodeError)
    if args.assemble is not None:
        try:
            print(write_assembled(args.config, args.assemble or None, listing_of, source_of),
                  file=out)
        except unread as err:
            print(f"FAIL mutants-entries: {err}", file=out)
            return 2
        return 0
    if args.rekey or args.positions:
        try:
            convert(args.rekey or args.positions, listing_of, source_of, bool(args.rekey), out)
        except (subprocess.CalledProcessError, RuntimeError, OSError) as err:
            print(f"FAIL mutants-entries: {err}", file=out)
            return 2
        except (ValueError, tomllib.TOMLDecodeError) as err:
            print(f"FAIL mutants-entries: nothing written: {err}", file=out)
            return 1
        return 0
    try:
        sources, read, faults = read_tree(args.config)
        entries = [e for e in read if isinstance(e, Entry)]
        keys = [e for e in read if isinstance(e, Key)]
        listing = []
        for file in sorted({e.file for e in read}):
            listing.extend(listing_of(file))
        verdicts = check(entries, listing)
        keyed = resolve(keys, listing, source_of)
    except unread as err:
        print(f"FAIL mutants-entries: {err}", file=out)
        return 2
    for fault in faults:
        print(fault, file=out)
    failures = report(verdicts, out) + report_keys(keyed, out)
    files = len({e.file for e in read})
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
        print(f"FAIL mutants-entries: {failures} of {len(read)} entries do not name exactly "
              f"one listed mutant ({files} files listed)", file=out)
    if failures or faults:
        return 1
    print(f"PASS mutants-entries: {len(read)} entries, each one listed mutant "
          f"({files} files, {len(dict.fromkeys(listing))} mutants listed)", file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
