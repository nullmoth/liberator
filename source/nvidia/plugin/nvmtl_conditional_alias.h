#ifndef NVMTL_CONDITIONAL_ALIAS_H
#define NVMTL_CONDITIONAL_ALIAS_H

#import <Foundation/Foundation.h>
#include <stdint.h>

typedef struct {
    NSUInteger start;
    NSUInteger end;
} nvmtl_metadata_span;

static BOOL nvmtl_ascii_digit(unichar ch) { return ch >= '0' && ch <= '9'; }

static NSDictionary<NSNumber *, NSValue *> *nvmtl_metadata_spans(NSString *air, NSUInteger minimum) {
    NSMutableDictionary<NSNumber *, NSValue *> *spans = [NSMutableDictionary new];
    NSUInteger lineEnd = air.length;
    while (lineEnd > minimum) {
        while (lineEnd && ([air characterAtIndex:lineEnd - 1] == '\n' || [air characterAtIndex:lineEnd - 1] == '\r'))
            lineEnd--;
        if (lineEnd <= minimum) break;
        NSRange newline = [air rangeOfString:@"\n" options:NSBackwardsSearch
                                       range:NSMakeRange(minimum, lineEnd - minimum)];
        NSUInteger lineStart = newline.location == NSNotFound ? minimum : newline.location + 1;
        NSUInteger cursor = lineStart;
        if ([air characterAtIndex:cursor] == '!' && cursor + 1 < lineEnd && nvmtl_ascii_digit([air characterAtIndex:cursor + 1])) {
            cursor++;
            uint64_t identifier = 0;
            while (cursor < lineEnd && nvmtl_ascii_digit([air characterAtIndex:cursor])) {
                identifier = identifier * 10 + ([air characterAtIndex:cursor] - '0');
                if (identifier > UINT32_MAX) return nil;
                cursor++;
            }
            NSString *prefix = @" = !{";
            if (cursor + prefix.length <= lineEnd &&
                [[air substringWithRange:NSMakeRange(cursor, prefix.length)] isEqualToString:prefix]) {
                NSUInteger bodyStart = cursor + prefix.length;
                NSUInteger close = bodyStart;
                while (close < lineEnd && [air characterAtIndex:close] != '}') close++;
                if (close == lineEnd) return nil;
                NSNumber *key = @((uint32_t)identifier);
                if (spans[key]) return nil;
                nvmtl_metadata_span span = { bodyStart, close };
                spans[key] = [NSValue value:&span withObjCType:@encode(nvmtl_metadata_span)];
            }
        }
        lineEnd = newline.location == NSNotFound ? minimum : newline.location;
    }
    return spans;
}

static BOOL nvmtl_metadata_span_for(NSDictionary<NSNumber *, NSValue *> *spans,
                                    uint32_t identifier, nvmtl_metadata_span *span) {
    NSValue *value = spans[@(identifier)];
    if (!value) return NO;
    [value getValue:span];
    return span->start <= span->end;
}

static NSArray<NSNumber *> *nvmtl_metadata_refs(NSString *air, nvmtl_metadata_span span) {
    NSMutableArray<NSNumber *> *refs = [NSMutableArray new];
    for (NSUInteger i = span.start; i + 1 < span.end; i++) {
        if ([air characterAtIndex:i] != '!' || !nvmtl_ascii_digit([air characterAtIndex:i + 1])) continue;
        NSUInteger cursor = i + 1;
        uint64_t value = 0;
        while (cursor < span.end && nvmtl_ascii_digit([air characterAtIndex:cursor])) {
            value = value * 10 + ([air characterAtIndex:cursor] - '0');
            if (value > UINT32_MAX) return nil;
            cursor++;
        }
        [refs addObject:@((uint32_t)value)];
        i = cursor - 1;
    }
    return refs;
}

static NSString *nvmtl_metadata_type(NSString *air, nvmtl_metadata_span record) {
    NSString *marker = @"!\"air.arg_type_name\", !\"";
    NSRange hit = [air rangeOfString:marker options:NSLiteralSearch range:NSMakeRange(record.start, record.end - record.start)];
    if (hit.location == NSNotFound) return nil;
    NSUInteger start = NSMaxRange(hit), end = start;
    while (end < record.end && [air characterAtIndex:end] != '"') {
        if ([air characterAtIndex:end] == '\\') return nil;
        end++;
    }
    if (end == start || end == record.end) return nil;
    return [air substringWithRange:NSMakeRange(start, end - start)];
}

// Only one well-formed AIR entry can enable this path. Unknown or multi-entry layouts fall back to ordinary translation.
static BOOL nvmtl_has_conditional_buffer_alias(NSString *air, NSString *entry) {
    NSString *kernelKey = @"!air.kernel = !{";
    NSRange kernel = [air rangeOfString:kernelKey options:NSLiteralSearch];
    if (kernel.location == NSNotFound) return NO;
    NSUInteger lineEnd = kernel.location;
    while (lineEnd < air.length && [air characterAtIndex:lineEnd] != '\n') lineEnd++;
    NSRange second = [air rangeOfString:kernelKey options:NSLiteralSearch
                                  range:NSMakeRange(lineEnd, air.length - lineEnd)];
    if (second.location != NSNotFound) return NO;

    NSUInteger bodyStart = NSMaxRange(kernel), close = bodyStart;
    while (close < lineEnd && [air characterAtIndex:close] != '}') close++;
    if (close == lineEnd) return NO;
    nvmtl_metadata_span kernelList = { bodyStart, close };
    NSArray<NSNumber *> *kernelRefs = nvmtl_metadata_refs(air, kernelList);
    if (kernelRefs.count != 1) return NO;

    NSDictionary<NSNumber *, NSValue *> *spans = nvmtl_metadata_spans(air, kernel.location);
    if (!spans) return NO;
    nvmtl_metadata_span kernelRecord;
    if (!nvmtl_metadata_span_for(spans, kernelRefs[0].unsignedIntValue, &kernelRecord)) return NO;
    NSString *symbol = [NSString stringWithFormat:@"ptr @%@", entry];
    NSString *quotedSymbol = [NSString stringWithFormat:@"ptr @\"%@\"", entry];
    NSRange symbolRange = [air rangeOfString:symbol options:NSLiteralSearch
                                        range:NSMakeRange(kernelRecord.start, kernelRecord.end - kernelRecord.start)];
    if (symbolRange.location == NSNotFound)
        symbolRange = [air rangeOfString:quotedSymbol options:NSLiteralSearch
                                    range:NSMakeRange(kernelRecord.start, kernelRecord.end - kernelRecord.start)];
    if (symbolRange.location == NSNotFound) return NO;
    NSUInteger tailStart = NSMaxRange(symbolRange);
    if (tailStart >= kernelRecord.end || [air characterAtIndex:tailStart] != ',') return NO;
    nvmtl_metadata_span tail = { tailStart + 1, kernelRecord.end };
    NSArray<NSNumber *> *kernelTail = nvmtl_metadata_refs(air, tail);
    // AIR kernel records have argument metadata followed by function metadata. Do not guess on other layouts.
    if (kernelTail.count != 2) return NO;
    nvmtl_metadata_span argumentsBody;
    if (!nvmtl_metadata_span_for(spans, kernelTail[1].unsignedIntValue, &argumentsBody)) return NO;
    NSArray<NSNumber *> *arguments = nvmtl_metadata_refs(air, argumentsBody);
    if (!arguments.count) return NO;

    NSString *functionConstant = @"!\"air.function_constant\",";
    NSString *buffer = @"!\"air.buffer\",";
    NSString *location = @"!\"air.location_index\", i32 ";
    NSMutableDictionary<NSNumber *, NSString *> *typeBySlot = [NSMutableDictionary new];
    for (NSNumber *argument in arguments) {
        nvmtl_metadata_span record;
        if (!nvmtl_metadata_span_for(spans, argument.unsignedIntValue, &record)) return NO;
        NSRange range = NSMakeRange(record.start, record.end - record.start);
        if ([air rangeOfString:functionConstant options:NSLiteralSearch range:range].location == NSNotFound ||
            [air rangeOfString:buffer options:NSLiteralSearch range:range].location == NSNotFound) continue;
        NSRange binding = [air rangeOfString:location options:NSLiteralSearch range:range];
        NSString *type = nvmtl_metadata_type(air, record);
        if (binding.location == NSNotFound || !type) return NO;
        NSUInteger cursor = NSMaxRange(binding), slot = 0, first = cursor;
        while (cursor < record.end && nvmtl_ascii_digit([air characterAtIndex:cursor])) {
            slot = slot * 10 + ([air characterAtIndex:cursor] - '0');
            if (slot > 30) return NO;
            cursor++;
        }
        if (cursor == first || cursor == record.end || [air characterAtIndex:cursor] != ',') return NO;
        NSNumber *slotKey = @(slot);
        NSString *priorType = typeBySlot[slotKey];
        if (priorType && ![priorType isEqualToString:type]) return YES;
        typeBySlot[slotKey] = type;
    }
    return NO;
}

#endif
