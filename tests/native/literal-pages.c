#include <assert.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <stdio.h>
#define A2X_SLOTS 1
#include "a64_priv.h"
unsigned char *a2x_pg_sealed;
unsigned long a2x_alias_delta = 0x100000000UL;
int main(void) {
    const uintptr_t base = 0x240000000UL;
    unsigned char *original =
        mmap((void *)base, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    unsigned char *alias =
        mmap((void *)(base + a2x_alias_delta), 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    assert(original == (void *)base && alias == (void *)(base + a2x_alias_delta));
    a2x_pg_sealed = calloc(0x260000, 1);
    assert(a2x_pg_sealed);
    for (unsigned page = 0; page < 4; page++) {
        memset(original + 4096 * page, 0x21 + page, 4096);
        memset(alias + 4096 * page, 0x51 + page, 4096);
    }
    size_t ix = (base - 0x100000000UL) >> 12;
    a2x_pg_sealed[ix] = 1;
    a2x_pg_sealed[ix + 2] = 2;
    a2x_pg_sealed[ix + 3] = 1;
    assert(!mprotect(original, 4096, PROT_NONE));
    assert(!mprotect(original + 12288, 4096, PROT_NONE));
    unsigned char actual[32];
    for (unsigned offset = 4080; offset <= 4112; offset++)
        for (unsigned n = 1; n <= 16; n++) {
            cpyn(actual, original + offset, n);
            for (unsigned j = 0; j < n; j++)
                assert(actual[j] == (offset + j < 4096 ? 0x51 : 0x22));
        }
    cpyn(actual, original + 8192, 16);
    for (unsigned j = 0; j < 16; j++)
        assert(actual[j] == 0x23);
    cpyn(actual, original + 12280, 16);
    for (unsigned j = 0; j < 16; j++)
        assert(actual[j] == (j < 8 ? 0x23 : 0x54));
    /* A write keeps the real destination, and an unsealed read sees current bytes. */
    uint32_t value = 0x1234abcd;
    cpyn(original + 4096, &value, 4);
    assert(mld((uintptr_t)(original + 4096), 4) == value);
    assert(alias[4096] == 0x52);
    puts("PASS: 528 mixed-page reads, open-page freshness, unchanged store destination");
    return 0;
}
