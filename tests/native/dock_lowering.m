// Optional Intel NVMTL regression. Run with the RenderBox library from
// 26B123 and the plugin's own translator. No menu or system service needed.
// Set NVMTL_DOCK_TRANSLATOR to the path of libnvmtl_translate.dylib
// when running test_dock.sh to include these checks.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <assert.h>
#include <dlfcn.h>
#include <objc/runtime.h>

typedef int (*lower_fn)(const uint8_t *, size_t, uint32_t, uint8_t **, size_t *,
                        uint32_t *, char *, size_t);
typedef void (*release_fn)(uint8_t *, size_t);

static NSData *lower(lower_fn convert, release_fn dispose, NSData *module,
                     uint32_t flags, uint32_t report[4]) {
    uint8_t *out = NULL;
    size_t size = 0;
    char error[512] = {0};
    int rc = convert(module.bytes, module.length, flags, &out, &size, report, error, sizeof error);
    if (rc) return nil;
    assert(out && size);
    NSData *result = [NSData dataWithBytes:out length:size];
    dispose(out, size);
    return result;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        assert(argc == 2);
        void *translator = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
        assert(translator);
        lower_fn convert = dlsym(translator, "nvmtl_lower_buffer_addresses_ex");
        release_fn dispose = dlsym(translator, "nvmtl_translate_free");
        assert(convert && dispose);
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        NSURL *url = [NSURL fileURLWithPath:@"/System/Library/PrivateFrameworks/"
                      "RenderBox.framework/Resources/default.metallib"];
        id<MTLLibrary> library = [device newLibraryWithURL:url error:NULL];
        Class cls = NSClassFromString(@"NVMTLFunction");
        assert(library && cls);
        Ivar spv = class_getInstanceVariable(cls, "_spirv");
        assert(spv);
        unsigned guarded = 0, unchanged = 0, refused = 0;
        for (NSString *name in library.functionNames) @autoreleasepool {
            id<MTLFunction> f = [library newFunctionWithName:name];
            if (!f || (f.functionType != MTLFunctionTypeVertex &&
                       f.functionType != MTLFunctionTypeFragment)) continue;
            assert([f isKindOfClass:cls]);
            NSData *module = object_getIvar(f, spv);
            if (!module.length) continue; // Still needs specialization or linking.
            for (unsigned table = 0; table <= 2; table += 2) {
                uint32_t normal[4] = {0}, safe[4] = {0};
                NSData *first = lower(convert, dispose, module, table, normal);
                NSData *direct = lower(convert, dispose, module, table | 1, safe);
                assert((first == nil) == (direct == nil));
                if (!first) { refused++; continue; }
                assert(!memcmp(normal, safe, sizeof normal));
                if (normal[0] || normal[2]) {
                    // The old render path discarded first and requested the safe variant.
                    guarded++;
                } else {
                    assert([first isEqualToData:direct]);
                    unchanged++;
                }
            }
        }
        assert(guarded && unchanged);
        printf("PASS RenderBox lowering: %u guarded, %u unchanged, %u refused in both modes\n",
               guarded, unchanged, refused);
        dlclose(translator);
    }
    return 0;
}
