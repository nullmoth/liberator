#ifndef A2X_DOCK_PEER_H
#define A2X_DOCK_PEER_H

#include "dock_metal.h"
#include <mach/mach.h>
#include <objc/message.h>
#include <objc/runtime.h>

/* During SLSNewConnection, SkyLight asks LaunchServices for our bundle
   identifier. On Intel 26B123 this first acquires the session page with
   (-1, true), blocking on launchd if xpc_init_services is registering
   the helper's services. Let LaunchServices open the connection first.
   No application check-in, SkyLight connection or retained page here. */
static inline int a2x_dock_prepare_launch_services(void) {
    void *image = dlopen("/System/Library/Frameworks/CoreServices.framework/Versions/A/"
                         "Frameworks/LaunchServices.framework/Versions/A/LaunchServices",
                         RTLD_LAZY | RTLD_LOCAL | RTLD_NOLOAD);
    if (!image) return 0;
    const void *(*copy_page)(int, int) = dlsym(image, "_LSSharedMemoryCopyForSessionID");
    const void *page = copy_page ? copy_page(-1, 1) : NULL;
    int ready = page != NULL;
    if (page) CFRelease(page);
    dlclose(image);
    return ready;
}

/* SLSNewConnection creates a remote CAContext while launchd may be busy
   registering this process's XPC services. On 26B123 QuartzCore caches
   its default render server port and returns a separate send right per
   lookup. Mirror CA::Context::connect_remote's release. Do not establish
   a SkyLight connection on the worker or cache display state here. */
static inline int a2x_dock_prepare_render_server(void) {
    void *image = dlopen("/System/Library/Frameworks/QuartzCore.framework/"
                         "Versions/A/QuartzCore", RTLD_LAZY | RTLD_LOCAL | RTLD_NOLOAD);
    if (!image) return 0;
    mach_port_t (*get_port)(const char *) = dlsym(image, "CARenderServerGetServerPort");
    mach_port_t port = get_port ? get_port(NULL) : MACH_PORT_NULL;
    int ready = MACH_PORT_VALID(port) && mach_port_deallocate(mach_task_self(), port) == KERN_SUCCESS;
    dlclose(image);
    return ready;
}

/* During application check-in, SkyLight's first SessionGetInfo triggers
   CoreAnalytics::Client::get(). Its synchronous endpoint lookup queues
   behind our own XPC service registration on a busy launchd. Let the
   existing worker open the same connection first. The 26B123 Intel getter
   returns a borrowed singleton pointer. Leave events and policy to macOS. */
static inline void *a2x_dock_analytics_client(void) {
    void *image = dlopen("/System/Library/PrivateFrameworks/CoreAnalytics.framework/"
                         "Versions/A/CoreAnalytics", RTLD_LAZY | RTLD_LOCAL | RTLD_NOLOAD);
    if (!image) return NULL;
    void *(*get_client)(void) = dlsym(image, "_ZN13CoreAnalytics6Client3getEv");
    void *client = get_client ? get_client() : NULL;
    dlclose(image);
    return client;
}

/* On 26B123 NSMenuTrackingSession's first touch monitor synchronously looks
   up the BackBoard endpoint. When launchd is spawning SetStoreUpdateService
   that lookup stalls the menu's main thread. Resolve the existing framework's
   dispatch_once singleton after XPC registration. AppKit still owns the
   monitor, its context IDs and its lifetime. Never load an extra image. */
static inline id a2x_dock_menu_service(void) {
    Class cls = objc_lookUpClass("BKSTouchDeliveryObservationService");
    if (!cls) return nil;
    SEL shared = sel_registerName("sharedInstance");
    Method method = class_getClassMethod(cls, shared);
    if (!method || method_getNumberOfArguments(method) != 2) return nil;
    const char *types = method_getTypeEncoding(method);
    if (!types || types[0] != '@') return nil;
    return ((id (*)(id, SEL))objc_msgSend)((id)cls, shared);
}

/* The first menu text cell asks CoreText for the system font while
   launchd is starting SetStoreUpdateService. Resolve the font registry
   after our other service lookups, without creating AppKit objects or
   selecting the font the menu will use. */
static inline int a2x_dock_prepare_menu_font(void) {
    void *image = dlopen("/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText",
                         RTLD_LAZY | RTLD_LOCAL | RTLD_NOLOAD);
    if (!image) return 0;
    const void *(*create)(unsigned, double, const void *) =
        dlsym(image, "CTFontCreateUIFontForLanguage");
    const unsigned system_font = 2; /* kCTFontUIFontSystem */
    const void *font = create ? create(system_font, 0, NULL) : NULL;
    int ready = font != NULL;
    if (font) CFRelease(font);
    dlclose(image);
    return ready;
}

/* On 26B123, activating DockHelper's first listener synchronously registers
   the process's XPC services with launchd. Calling xpc_init_services alone
   just moves the stall to libxpc's dyld callback when AppKit loads App Intents
   and Writing Tools. WritingToolsUI brings in both App Intents images. Load
   the same dependency after device enumeration, then let libxpc register the
   resulting set while the main thread is still launching NSApplication.
   Leave the listener, subsequent image callbacks and fallback to libxpc. */
static inline void a2x_dock_prepare_peer(void *context) {
    void *pool = objc_autoreleasePoolPush();
    a2x_dock_prepare_launch_services();
    a2x_dock_analytics_client();
    a2x_dock_prepare_render_server();
    objc_autoreleasePoolPop(pool);

    a2x_dock_prepare_metal(context);
    void (*init_services)(void) = dlsym(RTLD_DEFAULT, "xpc_init_services");
    if (!init_services) return;

    pool = objc_autoreleasePoolPush();
    void *tools = dlopen("/System/Library/PrivateFrameworks/WritingToolsUI.framework/"
                         "Versions/A/WritingToolsUI", RTLD_LAZY | RTLD_LOCAL);
    if (tools) {
        init_services();
        dlclose(tools);
        a2x_dock_menu_service();
        a2x_dock_prepare_menu_font();
    }
    objc_autoreleasePoolPop(pool);
}

#endif
