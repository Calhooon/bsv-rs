#!/usr/bin/env python3
"""The compiler wrapper of a layout build (`RUSTC_WRAPPER`, set by `measure.py`).

Cargo calls it as `rustc_order.py <rustc> <arguments>`. When `BSV_LAYOUT_ORDER_DIR` names a
folder holding `<crate name>.order` for the crate being compiled, it adds one argument, the
linker's order file (`-C link-arg=-Wl,-order_file,<that file>`, ld64's); every other call is
passed through unchanged. Cargo does not see the argument, so the crate's metadata hash, and
with it every symbol name, is the same in every layout, and the order file drawn from the
binary as built names the symbols of every relink (`mkorder.py`).

Python 3.9 or later (the `python3` a macOS host ships); an older one is refused in words.
"""

from __future__ import annotations

import os
import sys

LEAST_PYTHON = (3, 9)


def require_python() -> None:
    """Refuses, in words, a Python older than `LEAST_PYTHON`."""
    if sys.version_info < LEAST_PYTHON:
        sys.exit("rustc_order.py: needs Python 3.9 or later")


def arguments(argv: list[str], folder: str | None) -> list[str]:
    """The command run: `argv` (the compiler and its arguments) and the order file, if any."""
    if not folder or "--crate-name" not in argv:
        return argv
    at = argv.index("--crate-name") + 1
    if at >= len(argv):
        return argv
    path = os.path.join(folder, argv[at] + ".order")
    if not os.path.isfile(path):
        return argv
    return [*argv, "-C", f"link-arg=-Wl,-order_file,{path}"]


def main() -> None:
    require_python()
    command = arguments(sys.argv[1:], os.environ.get("BSV_LAYOUT_ORDER_DIR"))
    if not command:
        sys.exit("rustc_order.py: no compiler to run")
    os.execvp(command[0], command)


if __name__ == "__main__":
    main()
