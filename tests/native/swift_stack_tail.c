// Intel macOS. Build with clang -O2 -arch x86_64 and source/interp/swift_door.s.
// All 64 stack slots must be placed exactly, including a 63-word guest
// tail ending at the last byte of a readable page.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

typedef unsigned long word;
extern void __arm2x86_swift_door(word, word *, unsigned char *, word, word, word *);
extern void capture(void);
extern void capture_registers(void);
__asm__(".text\n"
        "_capture_registers:\n"
        "movq %r13,(%rax)\n"       // swiftself -> indirect result
        "movq %r9,%rax\n"          // sixth integer -> first return value
        "retq\n"
        "_capture:\n"
        "movq $64,%rcx\n"
        "leaq 8(%rsp),%rsi\n"
        "rep movsq\n"
        "retq\n");

int main(void) {
    size_t page = (size_t)getpagesize();
    char *mem = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (mem == MAP_FAILED || mprotect(mem + page, page, PROT_NONE)) return 1;
    for (unsigned n = 6; n <= 8; ++n) {
        word xs[32] = {0}, out[64] = {0}, popped = 9;
        unsigned char vs[32 * 16] = {0};
        word *args = (word *)(mem + page) - (64 - (n - 6));
        for (unsigned i = 0; i < 64; ++i) {
            if (i < n - 6) xs[i + 6] = i + 1;
            else args[i - (n - 6)] = i + 1;
        }
        xs[0] = (word)out;
        __arm2x86_swift_door((word)capture, xs, vs, (word)args, n, &popped);
        if (popped) return 2;
        for (unsigned i = 0; i < 64; ++i) if (out[i] != i + 1) return 3;
    }
    // Register-only calls must not touch the stack argument area.
    word xs[32] = {0}, result = 0, popped = 9;
    unsigned char vs[32 * 16] = {0};
    xs[5] = 123;
    xs[8] = (word)&result;
    xs[20] = 456;
    xs[21] = 789;
    __arm2x86_swift_door((word)capture_registers, xs, vs, (word)(mem + page), 0, &popped);
    if (popped || xs[0] != 123 || result != 456 || xs[21] != 789) return 4;
    munmap(mem, 2 * page);
    puts("Swift register and 62/63/64-word stack calls passed");
    return 0;
}
