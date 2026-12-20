/* SIBulkSetAttributes takes a completion function as argument ten. Check
   the stack layout and callback dispatch without opening a system index. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

typedef void (*Completion)(void *, int);
unsigned char SIBulkSetAttributes(void *, const void *, const void *, long,
                                  const void *, const void *, const void *,
                                  unsigned, unsigned, Completion, void *, void *, unsigned);
void FinishBulk(void);
void FaultProbeBegin(void);
unsigned FaultProbeEnd(void);

#ifdef NATIVE_BULK_PROVIDER
#define NATIVE_PROBE
#include "block-boundary.c"

static Completion pending;
static void *saved;
unsigned char SIBulkSetAttributes(void *index, const void *ids, const void *parents,
                                  long count, const void *values, const void *extra,
                                  const void *flags, unsigned options, unsigned source,
                                  Completion done, void *context, void *token, unsigned tx) {
    unsigned char *base = index;
    assert(ids == base + 1 && parents == base + 2 && count == 3);
    assert(values == base + 4 && extra == base + 5 && flags == base + 6);
    assert(context == base + 7 && token == base + 8 && tx == 0xfedcba98u);
    assert(!pending);
    if (source == 12) {
        assert(options == 0x10005 && done);
        done(context, -7);
    } else {
        assert(source == 5 && options == 0x10004);
        pending = done;
        saved = context;
    }
    return done != NULL;
}
void FinishBulk(void) {
    assert(pending);
    Completion done = pending;
    pending = NULL;
    done(saved, 23);
}
#else
static unsigned char data[9];
static int calls;
static void complete(void *context, int result) {
    assert(context == data + 7);
    assert(result == (calls == 0 ? -7 : 23));
    calls++;
}
static unsigned char submit(unsigned options, unsigned source, Completion fn) {
    return SIBulkSetAttributes(data, data + 1, data + 2, 3, data + 4, data + 5,
                               data + 6, options, source, fn, data + 7, data + 8, 0xfedcba98u);
}
int main(void) {
    FaultProbeBegin();
    assert(submit(0x10005, 12, complete) == 1 && calls == 1);
    assert(submit(0x10004, 5, complete) == 1 && calls == 1);
    FinishBulk();
    assert(calls == 2);
    assert(submit(0x10004, 5, NULL) == 0 && calls == 2);
    unsigned faults = FaultProbeEnd();
    printf("Spotlight bulk completion: calls=%d recoverable_faults=%u\n", calls, faults);
    fflush(stdout);
    assert(!faults);
    puts("PASS: inline, deferred and null bulk completion");
}
#endif
