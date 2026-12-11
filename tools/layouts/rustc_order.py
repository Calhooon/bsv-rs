#!/usr/bin/env python3
"""The compiler wrapper of a layout build (`RUSTC_WRAPPER`, set by `measure.py`).

Cargo calls it as `rustc_order.py <rustc> <arguments>`. When `BSV_LAYOUT_ORDER_DIR` names a
folder holding `<crate name>.order` for the crate being compiled, it adds one argument, the
linker's order file: ld64's `-C link-arg=-Wl,-order_file,<that file>` on macOS, lld's
`-C link-arg=-Wl,--symbol-ordering-file,<that file>` on Linux (rustc links
x86_64-unknown-linux-gnu with its own lld since Rust 1.90; a GNU ld knows no such option and
stops the link in words). Every other call is passed through unchanged. Cargo does not see the argument, so the crate's metadata hash, and
with it every symbol name, is the same in every layout, and the order file drawn from the
binary as built names the symbols of every relink (`mkorder.py`).

Python 3.9 or later (the `python3` a macOS host ships); an older one is refused in words.
"""

from __future__ import annotations

import os
import sys

LEAST_PYTHON = (3, 9)

# The linker option that names an order file, by the platform `measure.py` admits.
ORDER_OPTION = {"darwin": "-order_file", "linux": "--symbol-ordering-file"}


def require_python() -> None:
    """Refuses, in words, a Python older than `LEAST_PYTHON`."""
    if sys.version_info < LEAST_PYTHON:
        sys.exit("rustc_order.py: needs Python 3.9 or later")


def order_option(platform: str) -> str:
    """The linker option that names an order file on `platform` (`sys.platform`); another
    platform is refused in words."""
    option = ORDER_OPTION.get("linux" if platform.startswith("linux") else platform)
    if option is None:
        sys.exit(f"rustc_order.py: no order file is known for the linker of {platform!r}")
    return option


def arguments(argv: list[str], folder: str | None, platform: str = sys.platform) -> list[str]:
    """The command run: `argv` (the compiler and its arguments) and the order file, if any."""
    if not folder or "--crate-name" not in argv:
        return argv
    at = argv.index("--crate-name") + 1
    if at >= len(argv):
        return argv
    path = os.path.join(folder, argv[at] + ".order")
    if not os.path.isfile(path):
        return argv
    return [*argv, "-C", f"link-arg=-Wl,{order_option(platform)},{path}"]


def main() -> None:
    require_python()
    command = arguments(sys.argv[1:], os.environ.get("BSV_LAYOUT_ORDER_DIR"))
    if not command:
        sys.exit("rustc_order.py: no compiler to run")
    os.execvp(command[0], command)


if __name__ == "__main__":
    main()
