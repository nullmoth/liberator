"""Compile and run tests/narrow8_planted.c: planted bool/char/pointer callees through the REAL a64_native_return_is_u8.
Built for x86_64 (the arch whose callees leave junk above the byte); on an arm64 Mac that runs under Rosetta. Skipped,
with the reason, where clang or an x86_64 runner is missing: a skip is UNKNOWN, never a pass."""
import pathlib, shutil, subprocess, sys, tempfile, unittest
R = pathlib.Path(__file__).resolve().parents[1]

def _can_run_x86_64():
    if sys.platform != "darwin":
        return False
    try:
        return subprocess.run(["/usr/bin/arch", "-x86_64", "/usr/bin/true"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False

class Planted(unittest.TestCase):
    @unittest.skipUnless(shutil.which("clang"), "clang not found: the planted-callee test did not run")
    @unittest.skipUnless(_can_run_x86_64(), "no x86_64 runner (not macOS, or Rosetta missing): the planted-callee test did not run")
    def test_planted_callees_through_the_real_rule(self):
        d = tempfile.mkdtemp()
        exe = str(pathlib.Path(d) / "np")
        cc = subprocess.run(["clang", "-w", "-arch", "x86_64", "-I", str(R / "source/interp"), "-include", str(R / "source/interp/a2x_flavour.h"),
                             str(R / "tests/narrow8_planted.c"), str(R / "tests/narrow8_planted_stubs.c"), "-o", exe],
                            capture_output=True, text=True, timeout=300)
        self.assertEqual(cc.returncode, 0, "compile/link failed:\n" + cc.stderr[-2000:])
        run = subprocess.run(["/usr/bin/arch", "-x86_64", exe], capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 0, "planted arm failed:\n" + run.stdout)
        # positive control: both NEG arms and the listed arms printed, so an empty run cannot pass
        self.assertEqual(run.stdout.count("ok  "), 9, run.stdout)
        self.assertNotIn("FAIL", run.stdout)

if __name__ == "__main__":
    unittest.main()
