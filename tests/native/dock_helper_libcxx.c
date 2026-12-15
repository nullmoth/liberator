/* On macOS 27.2 build 26B123, from the repository root
   cc -Wall -Wextra -Werror tests/native/dock_helper_libcxx.c -o dock_helper_test
   ./dock_helper_test

   Read the two fat entries without starting the XPC service. */
#include "../../source/interp/dock_helper.h"
#include <assert.h>
#include <libkern/OSByteOrder.h>
#include <mach-o/fat.h>
#include <stdio.h>
#include <stdlib.h>

static const char helper[] = "/System/Library/CoreServices/Dock.app/Contents/"
                             "XPCServices/DockHelper.xpc/Contents/MacOS/DockHelper";

int main(void) {
    FILE *f = fopen(helper, "rb");
    assert(f);
    struct fat_header h;
    struct fat_arch a[2];
    assert(fread(&h, sizeof h, 1, f) == 1);
    assert(OSSwapBigToHostInt32(h.magic) == FAT_MAGIC);
    assert(OSSwapBigToHostInt32(h.nfat_arch) == 2);
    assert(fread(a, sizeof *a, 2, f) == 2);
    for (int i = 0; i < 2; i++) {
        size_t n = OSSwapBigToHostInt32(a[i].size);
        assert(n == 158336);
        uint8_t *bytes = malloc(n);
        assert(bytes && fseek(f, OSSwapBigToHostInt32(a[i].offset), SEEK_SET) == 0);
        assert(fread(bytes, 1, n, f) == n);
        assert(a2x_dock_helper_defer_libcxx(helper, 1, bytes, n));
        assert(!a2x_dock_helper_defer_libcxx(helper, 2, bytes, n));
        assert(!a2x_dock_helper_defer_libcxx("/Applications/DockHelper", 1, bytes, n));
        assert(!a2x_dock_helper_defer_libcxx(helper, 1, bytes, n - 1));
        assert(!a2x_dock_helper_defer_libcxx(helper, 1, NULL, n));
        bytes[n - 1] ^= 1;
        assert(!a2x_dock_helper_defer_libcxx(helper, 1, bytes, n));
        free(bytes);
    }
    fclose(f);
    puts("PASS DockHelper libc++ eligibility for both slices and all fallback cases");
    return 0;
}
