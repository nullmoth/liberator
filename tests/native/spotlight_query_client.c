/* The same public MDQuery client runs natively and through A2X. The caller
   chooses the predicates and a small, already indexed folder. */
#include <CoreServices/CoreServices.h>
#include <stdio.h>
#include <stdlib.h>

static CFStringRef string(const char *value) {
    CFStringRef s = CFStringCreateWithCString(NULL, value, kCFStringEncodingUTF8);
    if (!s) exit(2);
    return s;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    CFStringRef directory = string(argv[1]);
    CFStringRef expected = string(argv[2]);
    CFArrayRef scope = CFArrayCreate(NULL, (const void **)&directory, 1,
                                     &kCFTypeArrayCallBacks);
    MDItemRef sample = MDItemCreate(NULL, expected);
    if (!sample) return 2;
    CFArrayRef items = CFArrayCreate(NULL, (const void **)&sample, 1,
                                     &kCFTypeArrayCallBacks);
    for (int i = 3; i < argc; ++i) {
        CFStringRef expression = string(argv[i]);
        MDQueryRef query = MDQueryCreate(NULL, expression, NULL, NULL);
        if (!query) return 3;
        CFStringRef parsed = MDQueryCopyQueryString(query);
        if (!parsed || !CFEqual(parsed, expression)) return 4;
        MDQuerySetSearchScope(query, scope, 0);
        if (!MDQueryExecute(query, kMDQuerySynchronous)) return 5;

        CFIndex count = MDQueryGetResultCount(query);
        int found = 0;
        for (CFIndex j = 0; j < count; ++j) {
            MDItemRef item = (MDItemRef)MDQueryGetResultAtIndex(query, j);
            if (!item) return 6;
            CFTypeRef path = MDItemCopyAttribute(item, kMDItemPath);
            if (!path) return 7;
            if (CFStringCompare((CFStringRef)path, expected, kCFCompareNonliteral)
                    == kCFCompareEqualTo) found = 1;
            CFRelease(path);
            if (found) break;
        }
        CFRelease(parsed);
        CFRelease(query);

        /* Compare a directory query with the same predicate restricted to
           this item's ID. A missing candidate can look like a bad predicate. */
        MDQueryRef restricted = MDQueryCreateForItems(NULL, expression, NULL, NULL, items);
        if (!restricted || !MDQueryExecute(restricted, kMDQuerySynchronous)) return 8;
        CFIndex matches = MDQueryGetResultCount(restricted);
        if (matches < 0 || matches > 1) return 9;
        printf("%ld %d %ld\n", (long)count, found, (long)matches);
        CFRelease(restricted);
        CFRelease(expression);
    }
    CFRelease(items);
    CFRelease(sample);
    CFRelease(scope);
    CFRelease(expected);
    CFRelease(directory);
    return 0;
}
