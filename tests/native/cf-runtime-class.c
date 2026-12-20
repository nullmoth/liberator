#include <CoreFoundation/CoreFoundation.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
/* Private ABI declared by Apple's CFRuntime.h, verified on 26B123. */
struct RuntimeClass {
    CFIndex version;
    const char *name;
    void (*init)(CFTypeRef);
    CFTypeRef (*copy)(CFAllocatorRef, CFTypeRef);
    void (*finalize)(CFTypeRef);
    Boolean (*equal)(CFTypeRef, CFTypeRef);
    CFHashCode (*hash)(CFTypeRef);
    CFStringRef (*format)(CFTypeRef, CFDictionaryRef);
    CFStringRef (*debug)(CFTypeRef);
    void (*reclaim)(CFTypeRef);
    uint32_t (*refcount)(intptr_t, CFTypeRef);
    uintptr_t alignment;
};
extern CFTypeID _CFRuntimeRegisterClass(const struct RuntimeClass *);
extern const struct RuntimeClass *_CFRuntimeGetClassWithTypeID(CFTypeID);
extern CFTypeRef _CFRuntimeCreateInstance(CFAllocatorRef, CFTypeID, CFIndex, unsigned char *);
extern void _CFRuntimeUnregisterClassWithTypeID(CFTypeID);
extern void FaultProbeBegin(void);
extern unsigned FaultProbeEnd(void);
static unsigned created, destroyed, equalities, hashes, descriptions;
static uint64_t *payload(CFTypeRef obj) { return (void *)((unsigned char *)obj + 16); }
static void initialize(CFTypeRef obj) {
    created++;
    *payload(obj) = UINT64_C(0x12345678abcdef01);
}
static void finalize(CFTypeRef obj) {
    assert(*payload(obj) == UINT64_C(0x12345678abcdef01));
    destroyed++;
}
static Boolean equal(CFTypeRef a, CFTypeRef b) {
    equalities++;
    return *payload(a) == *payload(b);
}
static CFHashCode hash(CFTypeRef a) {
    hashes++;
    return *payload(a);
}
static CFStringRef debug(CFTypeRef obj) {
    (void)obj;
    descriptions++;
    return CFStringCreateWithCString(NULL, "runtime probe", kCFStringEncodingUTF8);
}
static CFStringRef format(CFTypeRef obj, CFDictionaryRef opts) {
    (void)opts;
    return debug(obj);
}
static const struct RuntimeClass record = {
    0, "A2XRegressionRuntimeClass", initialize, NULL, finalize, equal, hash, format, debug, NULL, NULL, 0};
int main(void) {
    FaultProbeBegin();
    CFTypeID type = _CFRuntimeRegisterClass(&record);
    assert(type);
    const struct RuntimeClass *registered = _CFRuntimeGetClassWithTypeID(type);
    assert(registered == &record && registered->version == 0 && registered->name == record.name &&
           registered->alignment == 0);
    for (unsigned i = 0; i < 50; i++) {
        CFTypeRef a = _CFRuntimeCreateInstance(NULL, type, 8, NULL),
                  b = _CFRuntimeCreateInstance(NULL, type, 8, NULL);
        assert(a && b && CFGetTypeID(a) == type && CFEqual(a, b));
        assert(CFHash(a) == UINT64_C(0x12345678abcdef01));
        CFStringRef d = CFCopyDescription(a);
        assert(d);
        CFRelease(d);
        CFRelease(a);
        CFRelease(b);
    }
    _CFRuntimeUnregisterClassWithTypeID(type);
    unsigned faults = FaultProbeEnd();
    printf("CF runtime class: init=%u finalize=%u equal=%u hash=%u describe=%u faults=%u\n", created,
           destroyed, equalities, hashes, descriptions, faults);
    fflush(stdout);
    assert(created == 100 && destroyed == 100 && equalities == 50 && hashes == 50 && descriptions == 50 &&
           faults == 0);
    puts("PASS: real CF class registration, record identity, instance callbacks and balanced lifetime");
}
