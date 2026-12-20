#import <Foundation/Foundation.h>
#include <cassert>
#include <cstdio>
static int constructed, destroyed;
struct Guard {
    int ordinal;
    Guard() : ordinal(constructed++ % 2) {}
    ~Guard() {
        assert(ordinal == 1 - (destroyed % 2));
        ++destroyed;
    }
};
@interface DtorBase : NSObject {
  @public
    Guard baseGuard;
    __weak id reference;
}
@end
@implementation DtorBase
@end
@interface DtorChild : DtorBase {
    Guard childGuard;
}
@end
@implementation DtorChild
@end
@interface DtorInherited : DtorChild
@end
@implementation DtorInherited
@end

@interface WeakOnly : NSObject {
  @public
    __weak id reference;
}
@end
@implementation WeakOnly
@end

int main() {
    for (int i = 0; i < 100; i++) {
        @autoreleasepool {
            NSObject *target = [NSObject new];
            @autoreleasepool {
                DtorChild *holder = i % 2 ? [DtorInherited new] : [DtorChild new];
                holder->reference = target;
                assert(holder->reference == target);
                holder = nil;
                WeakOnly *weakOnly = [WeakOnly new];
                weakOnly->reference = target;
                assert(weakOnly->reference == target);
                weakOnly = nil;
            }
            // Destruction must precede freeing this object's weak referent.
            assert(constructed == 2 * (i + 1) && destroyed == constructed);
            target = nil;
        }
    }
    puts("PASS: 200 constructors/destructors, inherited destructors, and weak-only ivar cleanup");
}
