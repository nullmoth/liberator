// Call the dynamically realized Swift methods from native Objective-C.
#import <Foundation/Foundation.h>

@interface NSObject (MenuViewProbe)
- (NSObject *)layer;
- (BOOL)isFlipped;
@end

__attribute__((swiftcall))
int read_views(NSObject *object, NSObject *expected) {
    int passed = 0;
    for (int i = 0; i < 2000; ++i) {
        if ([object layer] == expected && ([object isFlipped] != 0) == ((i & 1) == 0)) ++passed;
    }
    return passed;
}
