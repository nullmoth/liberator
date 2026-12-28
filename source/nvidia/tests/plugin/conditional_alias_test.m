#import "../../plugin/nvmtl_conditional_alias.h"

static NSString *fixture(NSString *kernelList, NSString *nodes) {
    return [NSString stringWithFormat:@"!air.kernel = !{%@}\n%@\n", kernelList, nodes];
}

static NSString *argumentNode(NSInteger identifier, NSInteger slot, NSString *type) {
    return [NSString stringWithFormat:
        @"!%ld = !{i32 0, !\"air.function_constant\", !99, !\"air.buffer\", !\"air.location_index\", i32 %ld, !\"air.arg_type_name\", !\"%@\"}",
        (long)identifier, (long)slot, type];
}

static int check(NSString *name, BOOL got, BOOL want) {
    if (got == want) {
        printf("ok   %s\n", name.UTF8String);
        return 0;
    }
    fprintf(stderr, "FAIL %s: got %s, wanted %s\n", name.UTF8String, got ? "true" : "false", want ? "true" : "false");
    return 1;
}

int main(int argc, const char **argv) {
    @autoreleasepool {
        int failures = 0;
        NSString *positive = fixture(@"!0", [NSString stringWithFormat:
            @"!0 = !{ptr @entry, !1, !2}\n!1 = !{}\n!2 = !{!3, !4}\n%@\n%@\n!99 = !{i32 1}",
            argumentNode(3, 7, @"float"), argumentNode(4, 7, @"half")]);
        failures += check(@"ID 0 kernel node and same-slot typed buffer alias",
                          nvmtl_has_conditional_buffer_alias(positive, @"entry"), YES);

        NSString *differentSlots = fixture(@"!0", [NSString stringWithFormat:
            @"!0 = !{ptr @entry, !1, !2}\n!1 = !{}\n!2 = !{!3, !4}\n%@\n%@",
            argumentNode(3, 7, @"float"), argumentNode(4, 8, @"half")]);
        failures += check(@"different slots are not an alias", nvmtl_has_conditional_buffer_alias(differentSlots, @"entry"), NO);

        NSString *sameType = fixture(@"!0", [NSString stringWithFormat:
            @"!0 = !{ptr @entry, !1, !2}\n!1 = !{}\n!2 = !{!3, !4}\n%@\n%@",
            argumentNode(3, 7, @"float"), argumentNode(4, 7, @"float")]);
        failures += check(@"same-slot same-type buffers are not conditional aliases",
                          nvmtl_has_conditional_buffer_alias(sameType, @"entry"), NO);

        failures += check(@"entry mismatch fails closed", nvmtl_has_conditional_buffer_alias(positive, @"other"), NO);

        NSString *twoKernels = fixture(@"!0, !10", [NSString stringWithFormat:
            @"!0 = !{ptr @entry, !1, !2}\n!1 = !{}\n!2 = !{!3}\n%@\n"
             "!10 = !{ptr @other, !11, !12}\n!11 = !{}\n!12 = !{!13}\n%@",
            argumentNode(3, 7, @"float"), argumentNode(13, 7, @"half")]);
        failures += check(@"multi-kernel module fails closed", nvmtl_has_conditional_buffer_alias(twoKernels, @"entry"), NO);

        NSString *wrongTailShape = fixture(@"!0", [NSString stringWithFormat:
            @"!0 = !{ptr @entry, !1, !2, !3}\n!1 = !{}\n!2 = !{}\n!3 = !{!4, !5}\n%@\n%@",
            argumentNode(4, 7, @"float"), argumentNode(5, 7, @"half")]);
        failures += check(@"unrecognized kernel tail fails closed",
                          nvmtl_has_conditional_buffer_alias(wrongTailShape, @"entry"), NO);

        NSString *resultOnly = fixture(@"!0", [NSString stringWithFormat:
            @"!0 = !{ptr @entry, !1, !2}\n!1 = !{!3, !4}\n!2 = !{}\n%@\n%@",
            argumentNode(3, 7, @"float"), argumentNode(4, 7, @"half")]);
        failures += check(@"result metadata alias is ignored when argument list is empty",
                          nvmtl_has_conditional_buffer_alias(resultOnly, @"entry"), NO);

        NSString *duplicateKernelKey = [positive stringByAppendingString:@"!air.kernel = !{!0}\n"];
        failures += check(@"duplicate kernel metadata fails closed",
                          nvmtl_has_conditional_buffer_alias(duplicateKernelKey, @"entry"), NO);

        if (argc > 1) {
            NSString *path = [NSString stringWithUTF8String:argv[1]];
            NSString *air = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
            failures += check(@"captured NDArrayVectorMatrixMultiply_5_8 AIR",
                              air && nvmtl_has_conditional_buffer_alias(air, @"NDArrayVectorMatrixMultiply_5_8"), YES);
        }
        return failures ? 1 : 0;
    }
}
