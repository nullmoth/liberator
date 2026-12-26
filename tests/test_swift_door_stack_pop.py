"""Exercise the real x86-64 Swift door with planted ordinary, async and tail callees.

The guest bridge integration is optional: supply an already built, test-only A2X
host through A2X_TEST_HOST. Never use or alter a running system daemon.
"""
import os
import pathlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
DOOR = ROOT / 'source/interp/swift_door.s'
C = r'''
#include <stdint.h>
#include <stdio.h>
extern void __arm2x86_swift_door(unsigned long, unsigned long *, unsigned char *,
                                unsigned long, unsigned long, unsigned long *);
extern void normal(void), small(void), tail(void);
int main(void) {
    unsigned long regs[32] = {0}, stack[64] = {0}, popped;
    unsigned char vectors[128] = {0};
    void (*fn[])(void) = {normal, small, tail};
    unsigned long expected[] = {0, 8, 40};
    for (int n = 6; n <= 8; n++) {
        for (int i = 0; i < 3; i++) {
            popped = ~0UL;
            __arm2x86_swift_door((uintptr_t)fn[i], regs, vectors,
                                 (uintptr_t)stack, n, &popped);
            if (popped != expected[i] || regs[0] != 42) {
                printf("FAIL n=%d i=%d popped=%lu expected=%lu\n", n,i,popped,expected[i]);
                return 1;
            }
            printf("ok n=%d i=%d popped=%lu\n", n,i,popped);
        }
    }
    __arm2x86_swift_door((uintptr_t)tail, regs, vectors, (uintptr_t)stack, 8, 0);
    return regs[0] == 42 ? 0 : 2;
}
'''
NATIVE = r'''
.text
.globl _normal,_small,_tail
_normal:
.globl _$s5Probe6normalyyF
_$s5Probe6normalyyF:
 movq $42,%rax
 retq
_small:
.globl _$s5Probe5smallyyYaF
_$s5Probe5smallyyYaF:
 movq $42,%rax
 retq $8
_tail:
.globl _$s5Probe4tailyyYaF
_$s5Probe4tailyyYaF:
 movq $42,%rax
 retq $40
'''
GUEST = r'''
.text
.globl _main
_main:
 stp x29,x30,[sp,#-16]!
 mov x29,sp
 mov x6,#3
 mov x7,#4
 bl _$s5Probe6normalyyF
 cmp w0,#42
 b.ne fail1
 mov x9,sp
 cmp x9,x29
 b.ne fail2
 mov x6,#3
 mov x7,#4
 bl _$s5Probe5smallyyYaF
 cmp w0,#42
 b.ne fail3
 mov x9,sp
 cmp x9,x29
 b.ne fail4
 sub sp,sp,#32
 stp xzr,xzr,[sp]
 stp xzr,xzr,[sp,#16]
 mov x6,#3
 mov x7,#4
 bl _$s5Probe4tailyyYaF
 cmp w0,#42
 b.ne fail5
 mov x9,sp
 cmp x9,x29
 b.ne fail6
 mov w0,#0
 b done
fail1: mov w0,#101
 b done
fail2: mov w0,#102
 b done
fail3: mov w0,#103
 b done
fail4: mov w0,#104
 b done
fail5: mov w0,#105
 b done
fail6: mov w0,#106
done:
 mov sp,x29
 ldp x29,x30,[sp],#16
 ret
'''


def can_run_x86():
    if sys.platform != 'darwin':
        return False
    try:
        return subprocess.run(['/usr/bin/arch', '-x86_64', '/usr/bin/true'],
                              capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@unittest.skipUnless(can_run_x86(), 'requires macOS with an x86_64 runner')
class SwiftDoorPop(unittest.TestCase):
    def setUp(self):
        self.cc = shlex.split(os.environ.get('CC', 'clang'))
        if not self.cc or not shutil.which(self.cc[0]):
            self.skipTest('C compiler unavailable')
        self.flags = shlex.split(os.environ.get('CFLAGS', '')) + shlex.split(os.environ.get('LDFLAGS', ''))
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = pathlib.Path(self.tmp.name)
        (self.d / 'probe.c').write_text(C)
        (self.d / 'native.s').write_text(NATIVE)

    def compile(self, *args):
        p = subprocess.run([*self.cc, *self.flags, *map(str,args)], capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr[-2000:])

    def native(self, door):
        exe = self.d / 'probe'
        self.compile('-arch', 'x86_64', self.d / 'probe.c', self.d / 'native.s', door, '-o', exe)
        return subprocess.run(['/usr/bin/arch','-x86_64',str(exe)], capture_output=True, text=True, timeout=30)

    def test_real_door_reports_stack_pop(self):
        p = self.native(DOOR)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.stdout.count('ok n='), 9, p.stdout)

    def test_missing_pop_report_is_detected(self):
        original = DOOR.read_text()
        old = 'movq  %rax, (%r11)'
        # The historical failure left the output unset. Mutate only the report
        # store to zero; a tail callee must then fail the very same check.
        marker = next((line for line in original.splitlines() if line.strip() == old), None)
        self.assertIsNotNone(marker, 'adjust mutation if the assembly changes')
        self.assertEqual(original.count(marker), 1)
        mutant = self.d / 'mutant.s'
        mutant.write_text(original.replace(marker, '  movq $0, (%r11)'))
        p = self.native(mutant)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn('FAIL n=6 i=1 popped=0 expected=8', p.stdout)

    @unittest.skipUnless(os.environ.get('A2X_TEST_HOST'), 'set A2X_TEST_HOST to exercise a built test-only interpreter')
    def test_guest_stack_restored(self):
        (self.d / 'guest.s').write_text(GUEST)
        native, guest = self.d / 'native.dylib', self.d / 'guest'
        self.compile('-arch','x86_64','-dynamiclib', self.d/'native.s','-o',native)
        self.compile('-arch','arm64','-Wl,-undefined,dynamic_lookup',self.d/'guest.s','-o',guest)
        env = os.environ.copy()
        env.update(DYLD_INSERT_LIBRARIES=str(native), A2X_GUEST=str(guest))
        def run(host):
            return subprocess.run([str(pathlib.Path(host).resolve())],env=env,capture_output=True,text=True,timeout=30)
        new = run(os.environ['A2X_TEST_HOST'])
        self.assertEqual(new.returncode, 0, new.stdout + new.stderr)
        old = os.environ.get('A2X_TEST_OLD_HOST')
        if old:
            p = run(old)
            self.assertEqual(p.returncode, 106, p.stdout + p.stderr)

if __name__ == '__main__':
    unittest.main()
