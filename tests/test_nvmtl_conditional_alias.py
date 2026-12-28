"""Compile and exercise the AIR metadata guard used by NVMTLLibraryLoad."""
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HARNESS = ROOT / "source/nvidia/tests/plugin/conditional_alias_test.m"


@unittest.skipUnless(sys.platform == "darwin" and shutil.which("clang"), "requires macOS Foundation and clang")
class ConditionalAliasMetadata(unittest.TestCase):
    def test_fixture_and_negative_cases(self):
        with tempfile.TemporaryDirectory(prefix="nvmtl-alias-") as temp:
            exe = pathlib.Path(temp) / "conditional-alias-test"
            subprocess.run([
                shutil.which("clang"), "-fobjc-arc", "-framework", "Foundation",
                "-I", str(ROOT / "source/nvidia/plugin"), str(HARNESS), "-o", str(exe),
            ], check=True, capture_output=True, text=True)
            result = subprocess.run([str(exe)], check=False, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
