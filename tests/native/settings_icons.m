// Check the TableUI requests made by System Settings on 26B123 at both display scales.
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
- (void)setScale:(CGFloat)scale;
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

static int check(NSString *name, NSString *table, int points, int scale, BOOL refresh) {
    NSString *identifier = [@"com.apple." stringByAppendingString:name];
    // The extension itself is a bundle. Its exported row identifiers are types.
    BOOL isType = [name hasPrefix:@"graphic-icon."] || [name hasPrefix:@"settings.PrivacySecurity.extension."];
    id icon = isType ? [[NSClassFromString(@"ISIcon") alloc] initWithType:identifier]
                     : [[NSClassFromString(@"ISIcon") alloc] initWithBundleIdentifier:identifier];
    id descriptor = [NSClassFromString(@"ISImageDescriptor") imageDescriptorNamed:table];
    if (![descriptor respondsToSelector:@selector(setScale:)] ||
        ![icon respondsToSelector:@selector(getImageForImageDescriptor:completion:)]) return -1;
    [descriptor setSize:CGSizeMake(points, points)];
    [descriptor setScale:scale];
    size_t side = points * scale;
    __block int count = -1;
    __block BOOL done = NO;
    [icon getImageForImageDescriptor:descriptor completion:^(id image) {
        dispatch_async(dispatch_get_main_queue(), ^{
            count = foreground(image, side);
            done = YES;
        });
    }];
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:10];
    while (!done && deadline.timeIntervalSinceNow > 0)
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
    if (refresh && count == 0 && [icon respondsToSelector:@selector(generateImageWithDescriptor:)]) {
        printf("Requesting a fresh image for %s at %d pt @%dx\n", identifier.UTF8String, points, scale);
        count = foreground([icon generateImageWithDescriptor:descriptor], side);
    }
    return count;
}

static int checkAll(NSArray<NSString *> *names, NSString *table, int points, BOOL refresh) {
    int failed = 0;
    for (NSString *name in names) {
        for (int scale = 1; scale <= 2; scale++) {
            int count = check(name, table, points, scale, refresh);
            printf("%d pt @%dx %s foreground=%d\n", points, scale, name.UTF8String, count);
            if (count <= 0) failed++;
        }
    }
    return failed;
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
            @"graphic-icon.local-network", @"graphic-icon.vpn", @"graphic-icon.energy",
            @"graphic-icon.accessibility", @"graphic-icon.search", @"graphic-icon.wallpaper", @"graphic-icon.dark-mode",
            @"graphic-icon.display", @"graphic-icon.desktop", @"graphic-icon.notifications", @"graphic-icon.sound",
            @"graphic-icon.screen-time", @"graphic-icon.background-security-improvements",
            @"graphic-icon.content-and-privacy-restrictions"];
        NSArray *rows = @[@"SystemProfiler.AboutExtension", @"settings.Storage", @"LoginItems-Settings.extension",
            @"Startup-Disk-Settings.extension", @"BluetoothSettings", @"settings.PrivacySecurity.extension",
            @"graphic-icon.network.firewall"];
        // Privacy & Security uses both sizes. Its own types have separate cache entries
        // even when the same symbol appears in the sidebar (e.g. Local Network).
        NSArray *privacy = @[@"graphic-icon.privacy", @"graphic-icon.location", @"graphic-icon.passkey",
            @"graphic-icon.internal-drive", @"settings.PrivacySecurity.extension.privacy-filesandfolders",
            @"settings.PrivacySecurity.extension.privacy-localnetwork", @"graphic-icon.developer-tools",
            @"graphic-icon.bluetooth", @"graphic-icon.screen-recording", @"graphic-icon.microphone",
            @"settings.PrivacySecurity.extension.privacy-accessibility", @"graphic-icon.video-camera",
            @"graphic-icon.input-monitoring", @"graphic-icon.waveform", @"graphic-icon.remote-desktop",
            @"graphic-icon.motion-and-fitness", @"graphic-icon.focus", @"graphic-icon.automation",
            @"graphic-icon.sensitive-media-check", @"settings.PrivacySecurity.extension.privacy-analytics",
            @"settings.PrivacySecurity.extension.privacy-advertising", @"settings.PrivacySecurity.extension.FileVault"];
        int failed = checkAll([sidebar arrayByAddingObjectsFromArray:privacy], *table, 24, refresh);
        failed += checkAll([rows arrayByAddingObjectsFromArray:privacy], *table, 32, refresh);
        return failed ? 1 : 0;
    }
}
