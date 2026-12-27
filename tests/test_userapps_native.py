"""Exercise native bundle seals and routed hosts with real ad-hoc Mach-O signatures."""
import hashlib
import os
import plistlib
import shutil
import subprocess
import sys
import unittest

from tests import test_userapps_owner as owner


LIPO = shutil.which('lipo')


def has_x86_64():
    if not LIPO:
        return False
    p = subprocess.run([LIPO, '-archs', '/usr/bin/true'], capture_output=True, text=True)
    return p.returncode == 0 and 'x86_64' in p.stdout.split()


def cmd(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def digest(path):
    with open(path, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()


@unittest.skipUnless(owner.ARM and sys.platform == 'darwin' and has_x86_64(), 'requires macOS Mach-O tools')
class NativeBundles(unittest.TestCase):
    setUp = owner.UserAppsOwner.setUp
    tearDown = owner.UserAppsOwner.tearDown
    put = staticmethod(owner.UserAppsOwner.put)
    app = owner.UserAppsOwner.app
    run_script = owner.UserAppsOwner.run_script
    routed = owner.UserAppsOwner.routed
    root_writes_in = owner.UserAppsOwner.root_writes_in

    def bundle(self, parent, name, kind):
        a = self.app(parent, name, name, program=False)
        c = os.path.join(a, 'Contents')
        with open(os.path.join(c, 'Info.plist'), 'wb') as f:
            plistlib.dump({'CFBundleExecutable': name, 'CFBundleIdentifier': 'org.example.' + name,
                           'CFBundlePackageType': 'APPL', 'CFBundleVersion': '1'}, f)
        exe = os.path.join(c, 'MacOS', name)
        os.makedirs(os.path.dirname(exe))
        if kind == 'arm':
            self.put(exe, owner.ARM, 0o755)
        else:
            cmd(LIPO, '-thin', 'x86_64', '/usr/bin/true', '-output', exe + '.x86')
            self.put(exe + '.arm', owner.ARM, 0o755)
            cmd(LIPO, '-create', exe + '.x86', exe + '.arm', '-output', exe)
            os.unlink(exe + '.x86')
            os.unlink(exe + '.arm')
        os.chmod(exe, 0o755)
        return a, exe

    def sign(self, app, ident=None):
        args = ['/usr/bin/codesign', '--force', '--sign', '-']
        if ident:
            args.extend(['--identifier', ident])
        cmd(*args, app)
        self.verify(app)

    def verify(self, app):
        cmd('/usr/bin/codesign', '--verify', '--deep', '--strict', app)

    def fake_route(self):
        # Preserve real code signatures on the replacement; only route operations are simulated.
        host = os.path.join(self.adir, 'fake-host')
        cmd(LIPO, '-thin', 'x86_64', '/usr/bin/false', '-output', host)
        os.chmod(host, 0o755)
        cmd('/usr/bin/codesign', '--force', '--sign', '-', '--identifier', '.a2xhost-mac', host)
        self.put(os.path.join(self.adir, 'mkroute.sh'),
                 '#!/bin/bash\ncp "$A2X_DIR/fake-host" "$3"\n', 0o755)

    def test_universal_app_preserves_signed_arm_helper(self):
        self.fake_route()
        native, main = self.bundle(self.users, 'Native', 'universal')
        helper, exe = self.bundle(os.path.join(native, 'Contents'), 'Helper', 'arm')
        self.sign(helper)
        self.sign(native)
        before = digest(exe)
        r = self.run_script(me=self.uid)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(digest(exe), before, 'native app helper was changed')
        self.verify(native)

    def test_arm_app_routes_main_and_nested_helper(self):
        self.fake_route()
        arm, main = self.bundle(self.users, 'Arm', 'arm')
        helper, exe = self.bundle(os.path.join(arm, 'Contents', 'Helpers'), 'Helper', 'arm')
        self.sign(helper)
        self.sign(arm)
        before = digest(main), digest(exe)
        r = self.run_script(me=self.uid)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotEqual(digest(main), before[0])
        self.assertNotEqual(digest(exe), before[1])

    def test_routed_universal_main_is_still_processed(self):
        self.fake_route()
        routed, main = self.bundle(self.users, 'Routed', 'universal')
        self.sign(routed, '.a2xhost-mac')
        helper, exe = self.bundle(os.path.join(routed, 'Contents', 'Helpers'), 'Helper', 'arm')
        self.sign(helper)
        before = digest(exe)
        r = self.run_script(me=self.uid)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotEqual(digest(exe), before, 'routed host must not suppress helpers')

    def test_native_nested_app_preserves_its_own_helpers(self):
        self.fake_route()
        arm, main = self.bundle(self.users, 'Arm', 'arm')
        native, _ = self.bundle(os.path.join(arm, 'Contents', 'Helpers'), 'Native', 'universal')
        helper, exe = self.bundle(os.path.join(native, 'Contents'), 'Helper', 'arm')
        self.sign(helper)
        self.sign(native)
        before = digest(exe)
        r = self.run_script(me=self.uid)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(digest(exe), before, 'nested native app helper was changed')
        self.verify(native)


if __name__ == '__main__':
    unittest.main()
