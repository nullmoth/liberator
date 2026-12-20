// Cold enumeration, both finished before the consumer and racing it.
// Each invocation runs in a fresh process. No Dock, window or event injection.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <assert.h>
#include <objc/runtime.h>
#include "../../source/interp/dock_metal.h"

int main(int argc, char **argv) {
    @autoreleasepool {
        assert(argc == 2);
        BOOL race = strcmp(argv[1], "race") == 0;
        assert(race || strcmp(argv[1], "first") == 0);
        dispatch_group_t group = dispatch_group_create();
        dispatch_group_async_f(group, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0),
                               NULL, a2x_dock_prepare_metal);
        dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC);
        if (!race) assert(dispatch_group_wait(group, deadline) == 0);
        Class prepared = objc_lookUpClass("NVMTLDevice");
        NSArray<id<MTLDevice>> *devices = MTLCopyAllDevices();
        assert(dispatch_group_wait(group, deadline) == 0);
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (!device) {
            puts("SKIP Metal unavailable");
            return 0;
        }
        if (!race && objc_lookUpClass("NVMTLDevice")) assert(prepared);
        assert([devices containsObject:device] && [MTLCopyAllDevices() containsObject:device]);

        id<MTLBuffer> buffer = [device newBufferWithLength:4096 options:MTLResourceStorageModeShared];
        id<MTLCommandQueue> queue = [device newCommandQueue];
        id<MTLCommandBuffer> command = [queue commandBuffer];
        id<MTLBlitCommandEncoder> encoder = [command blitCommandEncoder];
        assert(buffer.contents && encoder);
        [encoder fillBuffer:buffer range:NSMakeRange(0, buffer.length) value:0x5a];
        [encoder endEncoding];
        [command commit];
        [command waitUntilCompleted];
        assert(command.status == MTLCommandBufferStatusCompleted);
        const uint8_t *bytes = buffer.contents;
        for (NSUInteger i = 0; i < buffer.length; ++i) assert(bytes[i] == 0x5a);
        printf("PASS DockHelper Metal %s, %s\n", argv[1], device.name.UTF8String);
    }
    return 0;
}
