/* Regression cases from Raijin451, https://github.com/nullmoth/liberator/issues/93 */
/* Structs of floats passed by value from native code to a guest method. x86-64 packs two floats into one xmm register,
   arm64 gives every float its own. NSInvocation is the native caller. Build for arm64 in this folder:
     swiftc -target arm64-apple-macosx26.0 -import-objc-header shapes.h -parse-as-library -O -c methods.swift -o methods.o
     clang -arch arm64 -mmacosx-version-min=26.0 -fobjc-arc -c main.m -o main.o
     swiftc -target arm64-apple-macosx26.0 methods.o main.o -o float_struct_args && codesign -s - float_struct_args
   and run it on the interpreter. The exit status is the number of failed cases. */
#import "shapes.h"

@interface NSObject (FloatStructTarget)
@property NSString *out;
@end

static int failed;

static void check(const char *selector, int count, void **args, NSString *want) {
    id target = [[NSClassFromString(@"FloatStructTarget") alloc] init];
    SEL sel = sel_registerName(selector);
    NSInvocation *call = [NSInvocation invocationWithMethodSignature:[target methodSignatureForSelector:sel]];
    call.selector = sel;
    call.target = target;
    for (int i = 0; i < count; i++) [call setArgument:args[i] atIndex:2 + i];
    [call invoke];
    BOOL ok = [[target out] isEqualToString:want];
    failed += !ok;
    printf("%s %s got [%s] want [%s]\n", ok ? "ok  " : "FAIL", selector, [[target out] UTF8String], want.UTF8String);
}

int main(void) {
    @autoreleasepool {
        FourFloats four = {1, 2, 3, 4};
        TwoFloats p = {1, 2}, q = {3, 4};
        ThreeFloats three = {1, 2, 3};
        TwoDoubles doubles = {5, 6};
        NSRange range = {7, 8};
        CGRect rect = {{1, 2}, {3, 4}};
        id a = @"A", c = @"C", z = @"Z";
        long nine = 9, two = 2, eleven = 11;
        BOOL yes = 1, no = 0;
        float x = 7;
        double y = 8;
        check("menu:direction:rect:flag:option:off:on:eighth:ninth:", 9,
              (void *[]){&a, &nine, &four, &yes, &two, &no, &yes, &c, &z}, @"9 1.0,2.0,3.0,4.0 true 2 false true C Z");
        check("pair:pair:float:double:", 4, (void *[]){&p, &q, &x, &y}, @"1.0,2.0 3.0,4.0 7.0 8.0");
        check("three:int:", 2, (void *[]){&three, &eleven}, @"1.0,2.0,3.0 11");
        check("doubles:four:range:", 3, (void *[]){&doubles, &four, &range}, @"5.0,6.0 1.0,2.0,3.0,4.0 7,8");
        check("bigRect:pair:int:", 3, (void *[]){&rect, &p, &eleven}, @"1.0,2.0,3.0,4.0 1.0,2.0 11");
        check("plain:float:", 2, (void *[]){&x, &x}, @"7.0 7.0");
    }
    printf("failed=%d\n", failed);
    return failed;
}
