// Compare the caller's launchd service stubs in fresh processes. No UI or Dock.
#import <AppKit/AppKit.h>
#include <assert.h>
#include <objc/runtime.h>
#include "../../source/interp/dock_peer.h"

extern void xpc_init_services(void);

static void check_render_server(void) {
    mach_port_t (*get_port)(const char *) = dlsym(RTLD_DEFAULT, "CARenderServerGetServerPort");
    assert(get_port);
    mach_port_t port = get_port(NULL);
    assert(MACH_PORT_VALID(port));
    mach_port_urefs_t before, after;
    assert(mach_port_get_refs(mach_task_self(), port, MACH_PORT_RIGHT_SEND, &before) == KERN_SUCCESS);
    for (int i = 0; i < 8; ++i) assert(a2x_dock_prepare_render_server());
    dispatch_apply(16, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^(size_t i) {
        (void)i;
        assert(a2x_dock_prepare_render_server());
    });
    assert(mach_port_get_refs(mach_task_self(), port, MACH_PORT_RIGHT_SEND, &after) == KERN_SUCCESS);
    assert(before == after);
    assert(mach_port_deallocate(mach_task_self(), port) == KERN_SUCCESS);
}

static void main_registration(void) {
    void *image = dlopen("/System/Library/PrivateFrameworks/WritingToolsUI.framework/"
                         "Versions/A/WritingToolsUI", RTLD_LAZY | RTLD_LOCAL);
    assert(image);
    xpc_init_services();
    dlclose(image);
}

int main(int argc, char **argv) {
    @autoreleasepool {
        assert(argc == 2);
        __block id worker_service = nil;
        __block void *worker_client = NULL;
        void *main_client = NULL;
        if (!strcmp(argv[1], "normal")) {
            a2x_dock_prepare_metal(NULL);
            main_registration();
        } else {
            BOOL race = !strcmp(argv[1], "race");
            assert(race || !strcmp(argv[1], "early"));
            dispatch_group_t group = dispatch_group_create();
            dispatch_group_async(group, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                @autoreleasepool {
                    a2x_dock_prepare_peer(NULL);
                    worker_client = a2x_dock_analytics_client();
                    worker_service = a2x_dock_menu_service();
                }
            });
            if (race) {
                assert(a2x_dock_prepare_launch_services());
                assert(a2x_dock_prepare_render_server());
                main_client = a2x_dock_analytics_client();
                main_registration();
                assert(a2x_dock_menu_service());
            }
            assert(!dispatch_group_wait(group, dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC)));
            assert(worker_service && worker_client);
            if (race) assert(main_client == worker_client);
        }
        // The session page remains owned by LaunchServices. Callers may
        // acquire and release it again while a worker does the same.
        dispatch_apply(8, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^(size_t i) {
            (void)i;
            assert(a2x_dock_prepare_launch_services());
        });
        check_render_server();
        assert(a2x_dock_prepare_menu_font());
        NSFont *font = [NSFont systemFontOfSize:0];
        assert(font && font.pointSize > 0);
        main_client = a2x_dock_analytics_client();
        assert(main_client && (!worker_client || worker_client == main_client));
        Class cls = NSClassFromString(@"BKSTouchDeliveryObservationService");
        id service = ((id (*)(id, SEL))objc_msgSend)(cls, sel_registerName("sharedInstance"));
        assert(service && (!worker_service || worker_service == service));
        assert(objc_lookUpClass("WTWritingToolsViewController"));
        assert(objc_lookUpClass("LNProcessInstanceRegistryClient"));
        assert(objc_lookUpClass("_AppIntentsAppKitBridgeLoader"));

        char command[80];
        snprintf(command, sizeof command, "/bin/launchctl print pid/%d", getpid());
        return system(command) != 0;
    }
}
