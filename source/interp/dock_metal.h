#ifndef A2X_DOCK_METAL_H
#define A2X_DOCK_METAL_H

#include <dispatch/dispatch.h>
#include <dlfcn.h>

extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *);
extern void CFRelease(const void *);

/* The transparent anchor window first enumerates devices synchronously in
   +[NSCGSWindow createContext:]. That also starts NVMTL's RenderBox setup
   just as menu tracking needs launchd and WindowServer. Let Metal perform
   its own one-time registration earlier. Keep AppKit's normal enumeration
   and device selection, even if this call is still running or returns nil. */
static inline void a2x_dock_prepare_metal(void *unused) {
    (void)unused;
    void *pool = objc_autoreleasePoolPush();
    void *metal = dlopen("/System/Library/Frameworks/Metal.framework/Versions/A/Metal",
                         RTLD_LAZY | RTLD_LOCAL | RTLD_NOLOAD);
    if (metal) {
        const void *(*copy_devices)(void) = dlsym(metal, "MTLCopyAllDevices");
        const void *devices = copy_devices ? copy_devices() : NULL;
        if (devices) CFRelease(devices);
        dlclose(metal);
    }
    objc_autoreleasePoolPop(pool);
}

#endif
