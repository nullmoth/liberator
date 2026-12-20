#include <assert.h>
#include <stdint.h>
#include <stdio.h>
extern void FaultProbeBegin(void);
extern unsigned FaultProbeEnd(void);
extern const unsigned char literal_page[];
__asm__(".section __TEXT,__text,regular,pure_instructions\n.p2align 12\n.globl "
        "_literal_page\n_literal_page:\n.rept 8192\n.byte 0x5a\n.endr\n.text\n");
int main(void) {
    uint64_t sum = 0;
    FaultProbeBegin();
    for (unsigned i = 0; i < 100; i++)
        sum += *(const volatile uint32_t *)(literal_page + 4 * (i & 255));
    /* Deliberately cross a 4 KiB code-page boundary. */
    for (unsigned i = 0; i < 10; i++)
        sum += *(const volatile uint32_t *)(literal_page + 4094);
#if defined(__arm64__)
    /* Post-indexing and paired SIMD loads must update the base once,
       including when the source straddles two sealed pages. */
    const unsigned char *src = literal_page + 4088;
    uint64_t lo, hi;
    __asm__ volatile("ldp %0, %1, [%2], #16" : "=&r"(lo), "=&r"(hi), "+r"(src)::"memory");
    assert(lo == UINT64_C(0x5a5a5a5a5a5a5a5a) && hi == lo && src == literal_page + 4104);
    src = literal_page + 4088;
    uint64_t lanes[4];
    __asm__ volatile("ldp q0, q1, [%0], #32\n stp q0, q1, [%1]"
                     : "+&r"(src)
                     : "r"(lanes)
                     : "v0", "v1", "memory");
    for (unsigned k = 0; k < 4; ++k)
        assert(lanes[k] == lo);
    assert(src == literal_page + 4120);
#endif
    unsigned faults = FaultProbeEnd();
    assert(sum == UINT64_C(110) * UINT32_C(0x5a5a5a5a));
    printf("Literal boundary: checksum=%llu recoverable_faults=%u\n", (unsigned long long)sum, faults);
    fflush(stdout);
    assert(faults == 0);
    puts("PASS: sealed code literals read through their current data view");
}
