"""Exercise the host's actual stack argument decoder, without loading a guest."""
from pathlib import Path
import platform
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(platform.system() == "Darwin", "macOS host")
class StackLayoutCache(unittest.TestCase):
    def test_collision_and_reentry(self):
        host = (ROOT / "source/interp/host.c").read_text()
        start = host.index("#define A2X_STK_ARGS ")
        stop = host.index("/* WHICH ARGUMENTS ARE FUNCTION POINTERS", start)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "section.inc").write_text(host[start:stop])
            binary = path / "test"
            subprocess.run(
                ["cc", "-O2", "-I", tmp, str(ROOT / "tests/native/stack_layout_cache.c"), "-o", str(binary)],
                check=True,
            )
            subprocess.run([str(binary)], check=True, timeout=30)
