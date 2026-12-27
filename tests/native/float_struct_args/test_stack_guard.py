"""Exercise the by-value bridge's stack eligibility rules without a guest."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class StackGuard(unittest.TestCase):
    def test_stack_arguments(self):
        root = Path(__file__).resolve().parents[3]
        src = (root / "source/interp/objc_bridge.c").read_text()
        skipq = src[src.index("static const char *skipq("):].splitlines()[0]
        enc = src[src.index("static const char *enc_end("):src.index("/* A POINTEE")]
        skip = src[src.index("static const char *skip_block_sig("):src.index("/* A VECTOR TYPE")]
        bridge = src[src.index("#define A2X_BV_N"):src.index("#define A2X_SRET_N")]
        test = r"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define A2X_DBGENV(name) 0
""" + skipq + "\n" + enc + skip + bridge + r"""
int main(void) {
    /* self and selector occupy x0/x1. Six words fill x2..x7. */
    a2x_bv_put(4, "v@:{Rect=ffff}qqqqqqq");
    assert(a2x_bv_n == 1);
    a2x_bv_put(8, "v@:{Rect=ffff}qqqqqqc");
    a2x_bv_put(12, "v@:{Rect=ffff}qqqqqqs");
    a2x_bv_put(16, "v@:{Rect=ffff}qqqqqqi");
    a2x_bv_put(20, "v@:{Rect=ffff}qqqqqqB");
    assert(a2x_bv_n == 1);
    unsigned long gp[6] = {0,1,2,3,4,5}, stack[4] = {6,7,8,9}, xs[32] = {0};
    unsigned char xmm[128] = {0}, vs[512] = {0};
    float f[4] = {1,2,3,4}, got;
    memcpy(xmm, f, 8); memcpy(xmm + 16, f + 2, 8);
    assert(!a2x_tramp_byval(4, 1, gp, stack, xmm, xs, vs));
    assert(a2x_tramp_byval(4, 0, gp, stack, xmm, xs, vs));
    for (int i = 0; i < 8; ++i) assert(xs[i] == (unsigned long)i);
    for (int i = 0; i < 4; ++i) {
        memcpy(&got, vs + 16*i, 4); assert(got == f[i]);
    }
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / "guard.c").write_text(test)
            subprocess.run([os.environ.get("CC", "cc"), str(p / "guard.c"), "-o", str(p / "guard")], check=True)
            subprocess.run([str(p / "guard")], check=True)


if __name__ == "__main__":
    unittest.main()
