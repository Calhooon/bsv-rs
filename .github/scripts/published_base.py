#!/usr/bin/env python3
"""The last published release behind a commit: the base a speed reading is taken against (#1348).

A release's speed is read against the last version the registry serves, never against a tag that
was made and never published (`v0.9.2` was tagged and its package never reached the registry).
This script names that tag over crates.io's index by the rule `release-checks.yml`'s `semver`
job reads its baseline with: among the `v*` tags the head descends from, the newest by version
of the head's own kind whose version the index lists and does not mark yanked. The kind is the
version the head's `Cargo.toml` carries: a stable head's base is a stable tag (a prerelease tag
between two stable ones is passed over), a prerelease head's base a prerelease tag (`-beta.`), as
that job chooses by the tag it checks. An index answer that does not list `0.8.9`, a version
published long ago, is no answer and is refused, as that job refuses it. One difference, stated:
the head's own tag is excepted here, where that job, given a tag whose version is already
published, takes that version itself (and warns): a speed reading of a commit against itself
reads nothing.

    python3 -B .github/scripts/published_base.py [--head <rev>] [--index <file>]

It prints the tag on one line and exits 0; with no such tag it says so on stderr and exits 2;
with an index, or a head's `Cargo.toml`, it cannot read it exits 1. Without `--index` it reads
the index from `INDEX_URL`. The tags are listed by git in the repository the script is run in, newest first by
version (a prerelease before its release). `bench.yml`'s A/B (its default base) and
`RELEASING.md` step 4 (the stage-1 counts that hold a tag) read their base through it.
`test_published_base.py` holds the choice on planted tags and index answers; it reads no
network.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tomllib
import urllib.request

INDEX_URL = "https://index.crates.io/bs/v-/bsv-rs"
CRATE = "bsv-rs"
# A version the registry has served since 2026; an answer without it is no reading of the index.
ANCHOR = "0.8.9"


class UnreadableIndex(Exception):
    """The index answer cannot be read."""


def published(index_text: str) -> set[str]:
    """The versions the index lists for the crate and does not mark yanked."""
    listed: set[str] = set()
    served: set[str] = set()
    for line in index_text.splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as error:
            raise UnreadableIndex(f"an index line is not JSON: {error}") from error
        if not isinstance(entry, dict) or entry.get("name") != CRATE:
            continue
        version = entry.get("vers")
        if not isinstance(version, str):
            continue
        listed.add(version)
        if entry.get("yanked") is not True:
            served.add(version)
    if ANCHOR not in listed:
        raise UnreadableIndex(f"the index answer does not list {ANCHOR}: it is no reading of the index")
    return served


def of_kind(tag: str, prerelease: bool) -> bool:
    """Whether `tag` is of the head's kind, as `release-checks.yml`'s `semver` job reads it: a
    prerelease head's tags hold `-beta.`, a stable head's hold no `-`."""
    return "-beta." in tag if prerelease else "-" not in tag


def newest_published(tags: list[str], served: set[str], prerelease: bool = False) -> str | None:
    """The first of `tags` (newest first) of the head's kind whose version the registry serves."""
    for tag in tags:
        if tag.startswith("v") and of_kind(tag, prerelease) and tag[1:] in served:
            return tag
    return None


class UnreadableHead(Exception):
    """The head's `Cargo.toml` names no version."""


def head_is_prerelease(head: str) -> bool:
    """Whether the version the head's `Cargo.toml` carries is a prerelease (`X.Y.Z-...`)."""
    text = subprocess.run(
        ["git", "show", f"{head}:Cargo.toml"], check=True, capture_output=True, text=True
    ).stdout
    try:
        version = tomllib.loads(text)["package"]["version"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError) as error:
        raise UnreadableHead(f"the head's Cargo.toml names no package version: {error}") from error
    if not isinstance(version, str):
        raise UnreadableHead("the head's Cargo.toml names no package version")
    return "-" in version


def tags_behind(head: str) -> list[str]:
    """The `v*` tags `head` descends from, its own excepted, newest first by version."""
    out = subprocess.run(
        [
            "git",
            "-c",
            "versionsort.suffix=-",
            "tag",
            "--list",
            "v*",
            "--merged",
            head,
            "--no-contains",
            head,
            "--sort=-v:refname",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [line.strip() for line in out.splitlines() if line.strip()]


def read_index(path: str | None) -> str:
    if path is not None:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    with urllib.request.urlopen(INDEX_URL, timeout=60) as answer:  # noqa: S310 (a fixed https URL)
        body: bytes = answer.read()
    return body.decode("utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--head", default="HEAD", help="the commit whose base is named (default HEAD)")
    parser.add_argument("--index", help="the index answer as a file (default: read from the registry)")
    args = parser.parse_args(argv)
    try:
        served = published(read_index(args.index))
    except (UnreadableIndex, OSError, UnicodeDecodeError) as error:
        print(f"published_base: the registry's index cannot be read: {error}", file=sys.stderr)
        return 1
    try:
        prerelease = head_is_prerelease(args.head)
    except (UnreadableHead, subprocess.CalledProcessError) as error:
        print(f"published_base: the head's version cannot be read: {error}", file=sys.stderr)
        return 1
    tag = newest_published(tags_behind(args.head), served, prerelease)
    if tag is None:
        print(
            f"published_base: no v* tag of the head's kind behind {args.head} names a version the registry serves",
            file=sys.stderr,
        )
        return 2
    print(tag)
    return 0


if __name__ == "__main__":
    sys.exit(main())
