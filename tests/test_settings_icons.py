"""Exercise NVMTL policy selection and installation on temporary system and data volumes."""
import os
import plistlib
import unittest

from tests import test_legacy_nvidia_27 as base


ALLOW = "Library/GPUBundles/nvmtl-allow.txt"
METAL = b"# macOS 27: WindowServer must get the device, so it sits above the catch-all\nWindowServer\n*\n"
STOCK = (b"# the icon agent draws on the CPU: through this driver its layered icons come out transparent\n"
         b"-iconservicesagent\n" + METAL)
DRIVERS = {
    "Library/GPUBundles/NVMTLDriver.bundle/Contents/MacOS/NVMTLDriver": "2495059cf4f9bae5139e0706b1ee7fab",
    "Library/GPUBundles/nvmtl/libvulkan_nouveau.dylib": "908504968c9757d82340911ce5d63fda",
}


class SettingsIcons(unittest.TestCase):
    def setUp(self):
        p = self.volume = base.Package()
        p.setUp()
        self.addCleanup(p.tearDown)
        self.rules = p.data / ALLOW
        self.source = p.pkg / "payload" / ALLOW
        base.put(self.source, STOCK)
        installer = p.pkg / "install-driver.sh"
        script = installer.read_text()
        # Use tiny stand-ins for the two binaries. Keep the shipped policy and its checksums intact.
        with (p.pkg / "MANIFEST").open("a") as manifest:
            manifest.write(f"F 644 {base.md5(self.source)} /{ALLOW}\n")
            for path, pin in DRIVERS.items():
                binary = p.pkg / "payload" / path
                base.put(binary, path.encode())
                script = script.replace(pin, base.md5(binary))
                manifest.write(f"F 755 {base.md5(binary)} /{path}\n")
        # The unprivileged fixture owns the files and has no signed kernel collection loader.
        installer.write_text(script.replace('$a 0:0', f'$a {os.getuid()}:{os.getgid()}'))
        (p.bin / "chown").write_text("#!/bin/bash\nexit 0\n")
        (p.bin / "chown").chmod(0o755)
        with (p.pkg / "auxkcload-job.sh").open("a") as aux:
            aux.write("\naux_place() { return 0; }\n")

    def install(self, mode="--apply", ids=("2206", "1AEF")):
        rc, out = self.volume.run_drv(mode, ids=ids)
        self.assertEqual(rc, 0, out)
        return out

    def test_update_keeps_original_and_caches_and_is_idempotent(self):
        self.install(ids=("2D05",))
        self.assertEqual(self.rules.read_bytes(), STOCK)
        cache = self.volume.data / "Library/Caches/com.apple.iconservices.store/entry"
        base.put(cache)
        self.assertIn("allow Metal for iconservicesagent", self.install("--dry-run"))
        self.assertEqual(self.rules.read_bytes(), STOCK)
        self.assertIn(", 1 placed", self.install())
        self.assertEqual(self.rules.read_bytes(), METAL)
        self.assertEqual(self.source.read_bytes(), STOCK)
        backups = list(self.volume.data.glob("Library/NullMoth/backups/driver-*/" + ALLOW))
        self.assertEqual([b.read_bytes() for b in backups], [STOCK])
        self.assertIn(", 0 placed", self.install())
        self.assertTrue(cache.is_file())

    def test_rtx_4070_with_or_without_its_audio_function(self):
        base.put(self.rules, STOCK)
        for ids in (("2786",), ("22BC", "2786")):
            with self.subTest(ids=ids):
                self.assertIn("allow Metal for iconservicesagent on the RTX 4070", self.install("--dry-run", ids))
                self.assertEqual(self.rules.read_bytes(), STOCK)
        self.install(ids=("2786", "22BC"))
        self.assertEqual(self.rules.read_bytes(), METAL)
        self.assertEqual(self.source.read_bytes(), STOCK)
        self.assertIn(", 0 placed", self.install(ids=("2786",)))
        self.install("--uninstall", ids=("2786", "22BC"))
        self.assertEqual(self.rules.read_bytes(), STOCK)

    def test_install_and_uninstall_preserve_the_preexisting_file(self):
        base.put(self.rules, STOCK)
        self.install(ids=("2206",))
        self.assertEqual(self.rules.read_bytes(), METAL)
        self.install("--uninstall")
        self.assertEqual(self.rules.read_bytes(), STOCK)

    def test_custom_rules_survive(self):
        custom = b"-MyApp\n" + STOCK
        base.put(self.rules, custom)
        self.assertIn("kept custom NVMTL rules", self.install())
        self.assertEqual(self.rules.read_bytes(), custom)

    def test_linked_rules_are_not_replaced(self):
        self.rules.parent.mkdir(parents=True)
        self.rules.symlink_to(self.source)
        self.assertIn("kept NVMTL rules linked", self.install())
        self.assertTrue(self.rules.is_symlink())
        self.assertEqual(self.source.read_bytes(), STOCK)

    def test_unknown_hardware_build_or_renderer_keeps_the_package_policy(self):
        for ids in ((), ("1B80",), ("2206", "2D05"), ("2786", "2206"), ("2786", "2786"),
                    ("2786", "1AEF"), ("22BC",), ("2783", "22BC"), ("2709", "22BB")):
            with self.subTest(ids=ids):
                self.assertNotIn("allow Metal for iconservicesagent", self.install("--dry-run", ids))

        def check_both_cards():
            for ids in (("2206", "1AEF"), ("2786", "22BC")):
                with self.subTest(ids=ids):
                    self.assertNotIn("allow Metal for iconservicesagent", self.install("--dry-run", ids))

        p = self.volume
        manifest = p.pkg / "MANIFEST"
        for path in DRIVERS:
            binary = p.pkg / "payload" / path
            original = manifest.read_text()
            old = base.md5(binary)
            binary.write_bytes(b"another version")
            manifest.write_text(original.replace(old, base.md5(binary)))
            check_both_cards()
            binary.write_bytes(path.encode())
            manifest.write_text(original)
        (p.pkg / "BUILT-ON.txt").write_text("BuildVersion: 26B124\n")
        base.put(p.sys / "System/Library/CoreServices/SystemVersion.plist",
                 plistlib.dumps({"ProductBuildVersion": "26B124"}))
        check_both_cards()

    def test_tampered_source_is_rejected_before_filtering(self):
        self.source.write_bytes(METAL)
        rc, out = self.volume.run_drv("--dry-run", ids=("2206",))
        self.assertNotEqual(rc, 0)
        self.assertIn("changed /" + ALLOW, out)
        self.assertFalse(self.rules.exists())
