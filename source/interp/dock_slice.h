#ifndef A2X_DOCK_SLICE_H
#define A2X_DOCK_SLICE_H

#include <CommonCrypto/CommonDigest.h>
#include <stdint.h>
#include <string.h>

#define A2X_DOCK_HELPER_PATH "/System/Library/CoreServices/Dock.app/Contents/XPCServices/" \
                             "DockHelper.xpc/Contents/MacOS/DockHelper"

/* The dispatcher sees the complete universal binary, before choosing a
   host. An empty entitlement list is shared by many unrelated guests.
   Never use its common key to provision a DockHelper-specific host. */
static inline int a2x_dock_helper_file_26b123(const char *path, const void *file, size_t size) {
    static const unsigned char expected[CC_SHA256_DIGEST_LENGTH] = {
        0x00,0x19,0x04,0x4e,0xe7,0xfe,0x41,0xe2,0x1f,0xca,0x79,0x71,0x35,0x5f,0xe1,0x5e,
        0x66,0x01,0xa3,0x0e,0x1c,0x98,0xe6,0x66,0x70,0xef,0xf8,0x9f,0xcb,0xa5,0x24,0x2c
    };
    if (size != 338560 || !file || !path || strcmp(path, A2X_DOCK_HELPER_PATH)) return 0;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    return CC_SHA256(file, (CC_LONG)size, digest) && !memcmp(digest, expected, sizeof digest);
}

/* Restrict startup optimizations to these two inspected slices.
   Any new build, additional guest image or different path gets normal startup. */
static inline int a2x_dock_helper_26b123(const char *path, unsigned images,
                                         const uint8_t *slice, size_t size) {
    if (images != 1 || size != 158336 || !slice || !path || strcmp(path, A2X_DOCK_HELPER_PATH)) return 0;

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
