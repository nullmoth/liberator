// clang -arch arm64 -O2 table_load.c table_load.s -o /tmp/table_load
// Run through a diagnostic a2xhost-mac with and without ARM2X86_SLOTS=0.
// The repeated dispatches must not log "read as data 64 times" for the
// table page. The identical instruction must still read changing data.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern int choose(unsigned);
extern int64_t signed_load(const void *, uint64_t);

int main(void) {
    const int expected[] = {7, 11, 19, 7};
    int32_t words[] = {5, INT32_MIN};
    unsigned char bytes[8];
    for (unsigned i = 0; i < 20000; i++) {
        if (choose(i % 4) != expected[i % 4]) return 1;
        words[1] += 1;
        if (signed_load(words, 1) != words[1]) return 2;
        memcpy(bytes + 1, &words[1], 4);
        if (signed_load(bytes + 1, 0) != words[1]) return 3;
    }
    puts("20000 jump table, signed and unaligned loads passed");
}
