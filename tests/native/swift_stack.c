// From tests/native on x86_64 macOS. Run with and without the assembler flag.
// clang -Wa,-defsym,A2X_WM_BULK=1 -c ../../source/interp/swift_door.s -o /tmp/door.o
// clang -O2 swift_stack.c /tmp/door.o -o /tmp/stack
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern void __arm2x86_swift_door(unsigned long, unsigned long *, unsigned char *,
                                 unsigned long, unsigned long, unsigned long *);
extern void capture(void), capture_pop(void);

// Snapshot the 64 words seen by the callee, including any spilled x6 and x7.
// The second return sequence follows the Swift async calling convention.
__asm__(".text\n"
        "_capture:\n"
        "leaq 8(%rsp), %rsi\nmovl $64, %ecx\ncld\nrep movsq\nmovl $1234, %eax\nretq\n"
        "_capture_pop:\n"
        "leaq 8(%rsp), %rsi\nmovl $64, %ecx\ncld\nrep movsq\nmovl $1234, %eax\nretq $8\n");

int main(void) {
    unsigned long xs[32] = {0}, out[64];
    unsigned char vs[512] = {0};
    int page = getpagesize();
    char *mem = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (mem == MAP_FAILED || mprotect(mem + page, page, PROT_NONE)) return 1;

    for (unsigned r = 0; r < 1024; ++r) {
        for (unsigned count = 6; count <= 8; ++count) {
            unsigned extra = count - 6;
            // Put the last argument immediately before the guard page.
            unsigned long *sp = (unsigned long *)(mem + page) - (64 - extra);
            for (unsigned i = 0; i < 64 - extra; ++i) sp[i] = (r * 127UL) ^ i ^ 0x567889UL;
            for (unsigned pop = 0; pop < 2; ++pop) {
                unsigned long popped = 42;
                memset(out, 0, sizeof out);
                xs[0] = (unsigned long)out;
                xs[6] = 0xA56;
                xs[7] = 0xA57;
                __arm2x86_swift_door((unsigned long)(pop ? capture_pop : capture),
                                     xs, vs, (unsigned long)sp, count, &popped);
                if (xs[0] != 1234 || popped != 8 * pop) return 2;
                for (unsigned i = 0; i < extra; ++i) if (out[i] != xs[i + 6]) return 3;
                for (unsigned i = extra; i < 64; ++i) if (out[i] != sp[i - extra]) return 4;
            }
        }
    }
    munmap(mem, 2 * page);
    puts("6144 stack checks passed");
    return 0;
}
