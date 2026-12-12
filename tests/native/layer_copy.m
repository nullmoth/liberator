// macOS 27.2 with Metal, from tests/native. Build for both x86_64 and arm64.
//   clang -arch arm64 -fobjc-arc -c layer_copy.m -o /tmp/layer_copy.o
//   swiftc -target arm64-apple-macosx27.2 -O -parse-as-library layer_copy.swift /tmp/layer_copy.o -framework Metal -framework QuartzCore -o /tmp/layer_copy
// Run the x86_64 binary directly and the arm64 binary through a2xhost-mac.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/QuartzCore.h>

extern void *makeModel(void);
extern int32_t copyCount(void);

int main(void) {
    @autoreleasepool {
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        MTLTextureDescriptor *desc = [MTLTextureDescriptor
            texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm width:64 height:64 mipmapped:NO];
        desc.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
        id<MTLTexture> texture = [device newTextureWithDescriptor:desc];
        if (!texture) return 2;
        CARenderer *renderer = [CARenderer rendererWithMTLTexture:texture options:nil];
        if (!renderer) return 3;

        CGRect bounds = CGRectMake(0, 0, 64, 64);
        CALayer *parent = [CALayer layer];
        parent.frame = bounds;
        CALayer *model = CFBridgingRelease(makeModel());
        model.frame = bounds;
        model.mask.frame = bounds;
        [parent addSublayer:model];
        renderer.bounds = bounds;
        renderer.layer = parent;
        [CATransaction flush];
        [renderer beginFrameAtTime:CACurrentMediaTime() timeStamp:NULL];
        [renderer addUpdateRect:bounds];
        [renderer render];
        [renderer endFrame];
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, .025, false);

        model.frame = bounds;
        if (copyCount() != 0) return 4;
        // Implicit action lookup catches the exception raised by setMask:
        // on the copy. A raw guest IMP used to lose that native handler.
        for (int i = 0; i < 200; ++i) {
            @autoreleasepool {
                model.frame = CGRectOffset(bounds, 5, 0);
                model.frame = bounds;
                if (!CGRectEqualToRect(model.frame, bounds) || !model.mask) return 5;
            }
        }
        printf("copies=%d position=%.1f\n", copyCount(), model.position.x);
        return copyCount() == 400 ? 0 : 6;
    }
}
