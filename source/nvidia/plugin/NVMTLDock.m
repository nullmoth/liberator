#import "nvmtl_dock_air.h"

// Included after nvmtl_vk.c. RenderBox first loads its library and creates
// the descriptor heap on the thread that must finish the first menu frame.
// Both depend on a working device, but neither needs the menu or its shaders.
static void nvmtl_dock_prepare_resources(void *context)
{
    (void)context;
    @autoreleasepool {
        // Join the same dispatch_once as the library loader, including the
        // full translator cache tag. Never publish a provisional tag.
        if (!nvmtl_xlate_ready()) return;

        // The dummy image clear in ensure_descriptors_locked submits to
        // g_queue. Exclude normal submits as well as descriptor creation.
        // If either is busy, leave initialization to the first consumer.
        if (pthread_mutex_trylock(&g_desc_lock) != 0) return;
        if (pthread_mutex_trylock(&nvmtl_submit_mutex) == 0) {
            if (g_state == 1) (void)ensure_descriptors_locked();
            pthread_mutex_unlock(&nvmtl_submit_mutex);
        }
        pthread_mutex_unlock(&g_desc_lock);
    }
}

static void nvmtl_dock_prepare_frame(void)
{
    const char *name = getprogname();
    if (!name || strcmp(name, "DockHelper") != 0) return;

    char path[PROC_PIDPATHINFO_SIZE];
    if (proc_pidpath(getpid(), path, sizeof path) <= 0 ||
        strcmp(path, "/System/Library/CoreServices/Dock.app/Contents/XPCServices/"
                     "DockHelper.xpc/Contents/MacOS/DockHelper") != 0) return;

    atomic_store_explicit(&nvmtl_dock_air_enabled, true, memory_order_relaxed);
    dispatch_async_f(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0),
                     NULL, nvmtl_dock_prepare_resources);
}
