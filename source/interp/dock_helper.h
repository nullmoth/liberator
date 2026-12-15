#ifndef A2X_DOCK_HELPER_H
#define A2X_DOCK_HELPER_H

#include <CommonCrypto/CommonDigest.h>
#include <stdint.h>
#include <string.h>

/* Both 26B123 slices load native libc++ but none of their 277 imports
   need the guest C++ ABI. The only extra initializer at startup belongs
   to the guest library itself. Restrict the decision to the inspected
   executable bytes and a single guest image. A new build, a bundled
   guest dependency or a later dlopen keeps the usual C++ handling. */
static inline int a2x_dock_helper_defer_libcxx(const char *path, unsigned images,
                                               const uint8_t *slice, size_t size) {
    static const char helper[] = "/System/Library/CoreServices/Dock.app/Contents/XPCServices/"
                                 "DockHelper.xpc/Contents/MacOS/DockHelper";
    if (images != 1 || size != 158336 || !slice || !path || strcmp(path, helper)) return 0;

    static const unsigned char arm64e[CC_SHA256_DIGEST_LENGTH] = {
        0x7e,0xde,0xba,0x80,0x44,0xb6,0x02,0x5e,0x03,0x1d,0x92,0x72,0x66,0x7e,0x89,0x7a,
        0xc4,0x8e,0xde,0x98,0xd7,0x8a,0x96,0x14,0x7b,0xc2,0x58,0xa8,0x6c,0x69,0xda,0x31
    };
    static const unsigned char arm64e_x1[CC_SHA256_DIGEST_LENGTH] = {
        0x93,0x85,0x28,0x40,0x62,0x44,0x53,0xb9,0x3b,0x20,0x71,0x92,0x2c,0x18,0x4a,0x07,
        0xb1,0x9e,0x77,0x95,0xe1,0xe5,0x62,0x05,0x6c,0x80,0xcc,0xc0,0xcc,0xfc,0xef,0xae
    };
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    if (!CC_SHA256(slice, (CC_LONG)size, digest)) return 0;
    return !memcmp(digest, arm64e, sizeof digest) || !memcmp(digest, arm64e_x1, sizeof digest);
}

#endif
