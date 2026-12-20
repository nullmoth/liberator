#ifndef NVMTL_DOCK_AIR_H
#define NVMTL_DOCK_AIR_H

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <stdatomic.h>
#include <string.h>

static atomic_bool nvmtl_dock_air_enabled;
static const void *NVMTL_AIRTEXT_KEY = &NVMTL_AIRTEXT_KEY;

// Only the loader marks large AIR strings that will never be edited.
static NSString *nvmtl_air_text_made(NSString *s) {
    if (s.length >= 4096) objc_setAssociatedObject(s, NVMTL_AIRTEXT_KEY, @YES, OBJC_ASSOCIATION_RETAIN);
    return s;
}

enum {
    NVMTL_DOCK_NO_DYLD = 1,
    NVMTL_DOCK_NO_TABLE = 2,
    NVMTL_DOCK_NO_UNIFORM = 4
};

// RenderBox asks several consumers about the same module on the first frame.
// Cache only exclusions. A possible match still goes through the original
// parser. Keep the byte ranges bounded even if the text contains a NUL.
static unsigned nvmtl_dock_air_exclusions(NSString *air)
{
    static char key;
    if (!atomic_load_explicit(&nvmtl_dock_air_enabled, memory_order_relaxed) ||
        air.length < 4096 || !objc_getAssociatedObject(air, NVMTL_AIRTEXT_KEY)) return 0;
    NSNumber *cached = objc_getAssociatedObject(air, &key);
    if (cached) return cached.unsignedIntValue;

    NSData *data = [air dataUsingEncoding:NSUTF8StringEncoding];
    // For non-ASCII or unencodable text keep Foundation's comparison semantics.
    NSUInteger n = data.length;
    if (n != air.length) return 0;
    const void *p = data.bytes;
    unsigned absent = 0;
    if (!memmem(p, n, "@air.dyld_lib_table", sizeof("@air.dyld_lib_table") - 1))
        absent |= NVMTL_DOCK_NO_DYLD;
    // Metal 4 also has air.intersect.intersection_function_buffer.
    if (!memmem(p, n, "_function_table", sizeof("_function_table") - 1) &&
        !memmem(p, n, "_function_buffer", sizeof("_function_buffer") - 1))
        absent |= NVMTL_DOCK_NO_TABLE;
    if (!memmem(p, n, "_uniform_buffer", sizeof("_uniform_buffer") - 1))
        absent |= NVMTL_DOCK_NO_UNIFORM;
    objc_setAssociatedObject(air, &key, @(absent), OBJC_ASSOCIATION_RETAIN);
    return absent;
}

#endif
