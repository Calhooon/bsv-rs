"""The one reading of a path a script is told to write, given on its command line.

A path that begins with `-` is a flag in the wrong place (`--help` taken as the output file, which
is how a file named `--help` once reached the repository's root), never a file to write: it is
refused in words before anything is written. A file whose name does begin with `-` is still
reached by writing it `./-name`.

`output_path` and `output_text` are `argparse` types; `refusal` is the same rule for a script that
reads its arguments by hand.
"""

from __future__ import annotations

import argparse
from pathlib import Path


def refusal(text: str) -> str | None:
    """The words that refuse `text` as a path to write, or `None` when it may be written."""
    if text.startswith("-"):
        return (f"the path to write {text!r} begins with `-`: a flag is no file to write "
                f"(write ./{text} to mean a file of that name)")
    return None


def output_text(text: str) -> str:
    """An `argparse` type: `text`, refused when it begins with `-`."""
    message = refusal(text)
    if message is not None:
        raise argparse.ArgumentTypeError(message)
    return text


def output_path(text: str) -> Path:
    """An `argparse` type: `text` as a `Path`, refused when it begins with `-`."""
    return Path(output_text(text))
