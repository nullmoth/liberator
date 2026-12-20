// Build on macOS with clang -fobjc-arc -O2 dock_frame.m -framework Foundation.
// This test exercises the scheduling and locking rules without touching a GPU
// or launching the system service.
#import <Foundation/Foundation.h>
#include <assert.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <libproc.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *test_name, *path;
static int submitted, ready, attempts, g_state;
static pthread_mutex_t g_desc_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t nvmtl_submit_mutex = PTHREAD_MUTEX_INITIALIZER;

static int nvmtl_xlate_ready(void) { return ready; }
static int ensure_descriptors_locked(void)
{
    assert(pthread_mutex_trylock(&g_desc_lock) == EBUSY);
    assert(pthread_mutex_trylock(&nvmtl_submit_mutex) == EBUSY);
    attempts++;
    return 0;
}

static int test_path(pid_t pid, char *out, size_t capacity)
{
    assert(pid == getpid());
    if (!path) return -1;
    size_t len = strlcpy(out, path, capacity);
    assert(len < capacity);
    return (int)len;
}

static void test_schedule(dispatch_queue_t queue, void *context, dispatch_function_t work)
{
    assert(queue && !context);
    submitted++;
    work(context);
}

#define getprogname() test_name
#define proc_pidpath test_path
#define dispatch_async_f test_schedule
#include "../../source/nvidia/plugin/NVMTLDock.m"
#undef getprogname
#undef proc_pidpath
#undef dispatch_async_f

static void unlocked(pthread_mutex_t *lock)
{
    assert(pthread_mutex_trylock(lock) == 0);
    assert(pthread_mutex_unlock(lock) == 0);
}

static void test_air(NSString *text)
{
    const unsigned all = NVMTL_DOCK_NO_TABLE | NVMTL_DOCK_NO_DYLD | NVMTL_DOCK_NO_UNIFORM;
    assert(nvmtl_dock_air_exclusions(text) == all);
    assert(!nvmtl_dock_air_exclusions(nil));
    assert(!nvmtl_dock_air_exclusions(nvmtl_air_text_made(@"small")));
    assert(!nvmtl_dock_air_exclusions([text mutableCopy]));
    assert(!nvmtl_dock_air_exclusions(nvmtl_air_text_made([text stringByAppendingString:@"菜单"])));

    NSString *afterNul = [text stringByAppendingFormat:@"%C", (unichar)0];
    for (NSString *marker in @[@"@air.get_function_pointer_visible_function_table",
            @"@air.get_size_visible_function_table", @"@air.is_null_visible_function_table",
            @"@air.get_null_intersection_function_table", @"@air.set_buffer_intersection_function_table",
            @"@air.set_intersection_function_table", @"!\"air.visible_function_table\"",
            @"!\"air.intersection_function_table\"", @"air.intersect.intersection_function_buffer"]) {
        NSString *s = nvmtl_air_text_made([afterNul stringByAppendingString:marker]);
        assert(nvmtl_dock_air_exclusions(s) == (all & ~NVMTL_DOCK_NO_TABLE));
    }
    for (NSString *name in @[@"vs_uniform_buffer", @"fs_uniform_buffer"]) {
        NSString *s = nvmtl_air_text_made([name stringByAppendingString:text]);
        assert(nvmtl_dock_air_exclusions(s) == (all & ~NVMTL_DOCK_NO_UNIFORM));
    }
    NSString *dyld = nvmtl_air_text_made([afterNul stringByAppendingString:@"@air.dyld_lib_table"]);
    dispatch_apply(32, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^(size_t i) {
        (void)i;
        assert(nvmtl_dock_air_exclusions(dyld) == (all & ~NVMTL_DOCK_NO_DYLD));
    });
}

static void run(void)
{
    const char *helper = "/System/Library/CoreServices/Dock.app/Contents/XPCServices/"
                         "DockHelper.xpc/Contents/MacOS/DockHelper";
    ready = g_state = 1;
    path = helper;
    nvmtl_dock_prepare_frame();
    test_name = "Dock";
    nvmtl_dock_prepare_frame();
    test_name = "DockHelper";
    path = NULL;
    nvmtl_dock_prepare_frame();
    path = "/tmp/DockHelper";
    nvmtl_dock_prepare_frame();
    assert(submitted == 0 && attempts == 0);
    NSString *text = nvmtl_air_text_made([@"" stringByPaddingToLength:4096 withString:@"x" startingAtIndex:0]);
    assert(!nvmtl_dock_air_exclusions(text));

    path = helper;
    ready = 0;
    nvmtl_dock_prepare_frame();
    ready = 1;
    g_state = -1;
    nvmtl_dock_prepare_frame();
    g_state = 1;
    assert(pthread_mutex_lock(&g_desc_lock) == 0);
    nvmtl_dock_prepare_frame();
    assert(pthread_mutex_unlock(&g_desc_lock) == 0);
    assert(pthread_mutex_lock(&nvmtl_submit_mutex) == 0);
    nvmtl_dock_prepare_frame();
    assert(pthread_mutex_unlock(&nvmtl_submit_mutex) == 0);
    assert(submitted == 4 && attempts == 0);
    nvmtl_dock_prepare_frame();
    assert(submitted == 5 && attempts == 1);
    test_air(text);
    unlocked(&g_desc_lock);
    unlocked(&nvmtl_submit_mutex);
    puts("DockHelper frame preparation passed");
}

int main(void)
{
    @autoreleasepool { run(); }
    return 0;
}
