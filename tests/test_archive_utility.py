"""Exercise the Archive Utility bundle registration against the installed system."""
import pathlib
import subprocess
import sys
import tempfile
import unittest


class ArchiveUtility(unittest.TestCase):
    def test_helper_registration(self):
        build = subprocess.check_output(["sw_vers", "-buildVersion"], text=True).strip()
        if build != "26B123":
            self.skipTest("the dedicated host targets 26B123")
        src = pathlib.Path(__file__).parent / "native" / "archive_utility.c"
        with tempfile.TemporaryDirectory() as tmp:
            test = pathlib.Path(tmp) / "archive_utility"
            subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", src, "-o", test], check=True)
            subprocess.run([test], timeout=15, check=True)


def load_tests(loader, tests, pattern):
    # The Windows packaging suite treats a skipped test as a failure.
    return tests if sys.platform == "darwin" else unittest.TestSuite()
