// Check the TableUI requests made by System Settings on 26B123 at 2x.
// clang -fobjc-arc -framework Foundation -framework CoreGraphics settings_icons.m -o settings_icons
#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#include <dlfcn.h>
#include <sys/sysctl.h>

@interface NSObject (SettingsIconServices)
- (instancetype)initWithType:(NSString *)type;
- (instancetype)initWithBundleIdentifier:(NSString *)identifier;
+ (id)imageDescriptorNamed:(NSString *)name;
- (void)setSize:(CGSize)size;
- (void)getImageForImageDescriptor:(id)descriptor completion:(void (^)(id))reply;
- (id)generateImageWithDescriptor:(id)descriptor;
- (CGImageRef)CGImage;
@end

// These symbols have white strokes. Even the grey tiles without a symbol peak below 200.
// Treat a missing image or a transparent tile as an error, never as a stale background.
static int foreground(id image, size_t side) {
    CGImageRef cg = [image respondsToSelector:@selector(CGImage)] ? [image CGImage] : NULL;
    uint8_t rgba[64 * 64][4] = {0};
    if (!cg || side > 64 || CGImageGetWidth(cg) != side || CGImageGetHeight(cg) != side) return -1;
    CGColorSpaceRef rgb = CGColorSpaceCreateDeviceRGB();
    CGContextRef ctx = CGBitmapContextCreate(rgba, side, side, 8, side * 4, rgb,
                                            kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big);
    CGColorSpaceRelease(rgb);
    if (!ctx) return -1;
    CGContextDrawImage(ctx, CGRectMake(0, 0, side, side), cg);
    CGContextRelease(ctx);
    int white = 0;
    size_t opaque = 0;
    for (size_t i = 0; i < side * side; i++) {
        if (rgba[i][3] > 190) opaque++;
        if (rgba[i][0] > 215 && rgba[i][1] > 215 && rgba[i][2] > 215) white++;
    }
    return opaque > side * side / 2 ? white : -1;
}

static int check(NSString *name, NSString *table, int points, BOOL refresh) {
    NSString *identifier = [@"com.apple." stringByAppendingString:name];
    id icon = [name hasPrefix:@"graphic-icon."] ? [[NSClassFromString(@"ISIcon") alloc] initWithType:identifier]
                                                : [[NSClassFromString(@"ISIcon") alloc] initWithBundleIdentifier:identifier];
    id descriptor = [NSClassFromString(@"ISImageDescriptor") imageDescriptorNamed:table];
    if (!descriptor || ![icon respondsToSelector:@selector(getImageForImageDescriptor:completion:)]) return -1;
    [descriptor setSize:CGSizeMake(points, points)];
    __block int count = -1;
    __block BOOL done = NO;
    [icon getImageForImageDescriptor:descriptor completion:^(id image) {
        dispatch_async(dispatch_get_main_queue(), ^{
            count = foreground(image, points * 2);
            done = YES;
        });
    }];
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:10];
    while (!done && deadline.timeIntervalSinceNow > 0)
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    if (refresh && count == 0 && [icon respondsToSelector:@selector(generateImageWithDescriptor:)]) {
        printf("Requesting a fresh image for %s at %d pt\n", identifier.UTF8String, points);
        count = foreground([icon generateImageWithDescriptor:descriptor], points * 2);
    }
    return count;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        BOOL refresh = argc == 2 && !strcmp(argv[1], "--refresh-blank");
        char build[32];
        size_t length = sizeof(build);
        if ((argc != 1 && !refresh) || sysctlbyname("kern.osversion", build, &length, NULL, 0) || strcmp(build, "26B123")) {
            fprintf(stderr, "Usage on 26B123: settings_icons [--refresh-blank]\n");
            return 2;
        }
        void *lib = dlopen("/System/Library/PrivateFrameworks/IconServices.framework/IconServices", RTLD_LAZY);
        NSString *__unsafe_unretained *table = lib ? (NSString *__unsafe_unretained *)dlsym(lib, "kISImageDescriptorTableUIName") : NULL;
        if (!table || !*table) return 2;
        NSArray *sidebar = @[@"ControlCenter-Settings.extension", @"graphic-icon.gear", @"graphic-icon.wifi",
            @"graphic-icon.bluetooth", @"graphic-icon.local-network", @"graphic-icon.vpn", @"graphic-icon.energy",
            @"graphic-icon.accessibility", @"graphic-icon.search", @"graphic-icon.wallpaper", @"graphic-icon.dark-mode",
            @"graphic-icon.display", @"graphic-icon.desktop", @"graphic-icon.notifications", @"graphic-icon.sound",
            @"graphic-icon.focus", @"graphic-icon.screen-time", @"graphic-icon.privacy", @"graphic-icon.sensitive-media-check",
            @"graphic-icon.background-security-improvements", @"graphic-icon.content-and-privacy-restrictions"];
        NSArray *rows = @[@"SystemProfiler.AboutExtension", @"settings.Storage", @"LoginItems-Settings.extension",
            @"Startup-Disk-Settings.extension", @"BluetoothSettings", @"settings.PrivacySecurity.extension",
            @"graphic-icon.bluetooth", @"graphic-icon.input-monitoring", @"graphic-icon.microphone",
            @"graphic-icon.privacy", @"graphic-icon.sensitive-media-check"];
        int failed = 0;
        for (NSArray *group in @[sidebar, rows]) {
            int points = group == sidebar ? 24 : 32;
            for (NSString *name in group) {
                int count = check(name, *table, points, refresh);
                printf("%d pt %s foreground=%d\n", points, name.UTF8String, count);
                if (count <= 0) failed++;
            }
        }
        return failed ? 1 : 0;
    }
}
