#!/usr/bin/env python3
"""Layout k of a bench binary: the order file that relinks its objects in another layout.

    python3 -B tools/layouts/mkorder.py <binary as built> <seed k, 1 or more> <order file>

`-h` or `--help` prints this text and writes nothing; an order file that begins with `-` is
refused, so a flag is never taken for the file to write.

The binary's own text symbols (`nm -n`, types `t` and `T`, each name as `nm` prints it: with
Mach-O's leading underscore on macOS, without one on ELF, as each linker's order file names
them) in address order are cut into
eight contiguous blocks at seven cut points drawn by `random.Random(k)` (Python's Mersenne
Twister, whose `sample` and `shuffle` draw the same values in every Python from 3.2), and the
blocks are written in an order drawn by the same generator, drawn again while it is the
identity.
The file is handed to the linker at a relink of the same objects (`rustc_order.py`): every
function keeps its instructions, and every block moves, so every function's address, its
offset in a cache line and a page, and the distance of every call change, as a landing that
adds or removes code ahead of a module moves them. Layout 0 is the binary as cargo builds it
and has no order file. The order is a function of the binary's symbols and the seed alone.

Python 3.9 or later (the `python3` a macOS host ships); an older one is refused in words.
"""

from __future__ import annotations

import random
import subprocess
import sys

BLOCKS = 8
LEAST_PYTHON = (3, 9)


def require_python() -> None:
    """Refuses, in words, a Python older than `LEAST_PYTHON`."""
    if sys.version_info < LEAST_PYTHON:
        sys.exit("mkorder.py: needs Python 3.9 or later")


def text_symbols(binary: str) -> list[str]:
    """The binary's text symbols in address order."""
    out = subprocess.run(["nm", "-n", binary], capture_output=True, text=True, check=True).stdout
    symbols = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] in ("t", "T"):
            symbols.append(parts[2])
    return symbols


def order(symbols: list[str], seed: int) -> list[str]:
    """The symbols cut into `BLOCKS` blocks and the blocks permuted, both drawn from `seed`."""
    if seed < 1:
        raise ValueError("a seed is 1 or more: layout 0 is the binary as built, with no order file")
    n = len(symbols)
    if n <= BLOCKS:
        raise ValueError(f"{n} text symbols cannot be cut into {BLOCKS} blocks")
    draw = random.Random(seed)
    cuts = sorted(draw.sample(range(1, n), BLOCKS - 1))
    bounds = [0, *cuts, n]
    blocks = [symbols[bounds[i] : bounds[i + 1]] for i in range(BLOCKS)]
    index = list(range(BLOCKS))
    while index == list(range(BLOCKS)):
        draw.shuffle(index)
    return [symbol for i in index for symbol in blocks[i]]


def main(argv: list[str]) -> int:
    require_python()
    if any(arg in ("-h", "--help") for arg in argv[1:]):
        print(__doc__)
        return 0
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    binary, seed, out = argv[1], int(argv[2]), argv[3]
    if out.startswith("-"):
        print(f"mkorder.py: the order file {out!r} begins with `-`: a flag is no file to write "
              f"(write ./{out} to mean a file of that name)", file=sys.stderr)
        return 2
    symbols = order(text_symbols(binary), seed)
    with open(out, "w", encoding="utf-8") as handle:
        handle.write("\n".join(symbols) + "\n")
    print(f"{binary.rsplit('/', 1)[-1]} seed {seed}: {len(symbols)} symbols")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
