"""The package size gate (#1458): the ceiling below the registry's limit, the gate red over it
and green under it, judged on a stand-in file; nothing built."""

import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(__file__))

import package_size  # noqa: E402


def stand_in(directory: str, size: int) -> Path:
    path = Path(directory) / "bsv-rs-0.0.0.crate"
    path.write_bytes(b"\0" * size)
    return path


class Ceiling(unittest.TestCase):
    def test_the_ceiling_stands_below_the_registry_limit(self):
        self.assertEqual(package_size.REGISTRY_LIMIT, 10_485_760)
        self.assertEqual(package_size.CEILING, 9_961_472)
        self.assertLess(package_size.CEILING, package_size.REGISTRY_LIMIT)


class Gate(unittest.TestCase):
    def run_check(self, path: Path) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = package_size.main(["check", "--crate", str(path)])
        return code, out.getvalue()

    def test_a_package_over_the_ceiling_is_red(self):
        with tempfile.TemporaryDirectory() as directory:
            code, out = self.run_check(stand_in(directory, package_size.CEILING + 1))
        self.assertEqual(code, 1)
        self.assertIn("over the ceiling", out)
        self.assertIn("by 1 bytes", out)

    def test_a_package_past_the_registry_limit_is_red(self):
        with tempfile.TemporaryDirectory() as directory:
            code, _ = self.run_check(stand_in(directory, package_size.REGISTRY_LIMIT + 1))
        self.assertEqual(code, 1)

    def test_a_package_at_the_ceiling_is_green(self):
        with tempfile.TemporaryDirectory() as directory:
            code, out = self.run_check(stand_in(directory, package_size.CEILING))
        self.assertEqual(code, 0)
        self.assertIn("(0 bytes under it)", out)

    def test_a_package_under_the_ceiling_is_green(self):
        with tempfile.TemporaryDirectory() as directory:
            code, out = self.run_check(stand_in(directory, 1024))
        self.assertEqual(code, 0)
        self.assertIn(f"{package_size.CEILING - 1024} bytes under it", out)

    def test_a_package_that_is_not_there_is_red(self):
        with tempfile.TemporaryDirectory() as directory:
            code, _ = self.run_check(Path(directory) / "absent.crate")
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
