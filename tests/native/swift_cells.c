// x86_64 macOS 27.2 (26B123). Build for both x86_64 and arm64.
// clang -O2 -arch arm64 swift_cells.c -L"$(xcrun --show-sdk-path)/usr/lib/swift" -lswiftCore -o /tmp/swift_cells
// Run arm64 through a host built with A2X_APP_PROFILE=WindowManager.
// Run x86_64 directly. A generic host is the high-fault control.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

extern void *swift_cvw_initWithCopy(void *, const void *, const void *);
extern void swift_cvw_destroy(void *, const void *);

static volatile unsigned calls;
__attribute__((used, noinline)) static uint32_t enum_tag(const uint64_t *value) {
    ++calls;
    return *value & 1;
}

// Resolved single- and multi-payload layout strings. The input alternates tags.
static const uint64_t single[] = {0, 0, UINT64_C(18) << 56, 0, 8, 8, 8, 0};
static const uint64_t multi[]  = {0, 0, UINT64_C(21) << 56, 0, 2, 16, 8, 0, 8, 8, 8, 0};

static int exercise(const char *name, const uint64_t *layout, size_t size) {
    uint64_t *description = malloc(size);
    if (!description) return 1;
    memcpy(description, layout, size);
    description[3] = (uintptr_t)enum_tag;
    uintptr_t records[4] = {(uintptr_t)description, 0, 0, 0};
    void *metadata = &records[2];
    uint64_t in = 1, out = 0;
    swift_cvw_initWithCopy(&out, &in, metadata);
    swift_cvw_destroy(&out, metadata);
    calls = 0;
    struct rusage a, b;
    getrusage(RUSAGE_SELF, &a);
    uint64_t start = clock_gettime_nsec_np(CLOCK_MONOTONIC);
    int ok = 1;
    for (int i = 0; i < 2000; ++i) {
        in = i + 1;
        out = 0;
        swift_cvw_initWithCopy(&out, &in, metadata);
        ok &= out == in;
        swift_cvw_destroy(&out, metadata);
    }
    uint64_t ns = clock_gettime_nsec_np(CLOCK_MONOTONIC) - start;
    getrusage(RUSAGE_SELF, &b);
    free(description);
    long faults = b.ru_minflt - a.ru_minflt;
    printf("%s calls=%u faults=%ld ms=%.3f\n", name, calls, faults, ns / 1e6);
    if (!ok || calls != 4000) return 2;
    // Allow first-use faults. Repeated signal delivery costs one per tag.
    return faults < 1000 ? 0 : 3;
}

int main(void) {
    int a = exercise("single", single, sizeof single);
    int b = exercise("multi", multi, sizeof multi);
    return a ? a : b;
}
