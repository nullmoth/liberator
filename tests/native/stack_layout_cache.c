// Test the actual host.c stack decoder and both entry points, isolated from loader dependencies.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <assert.h>
#include <malloc/malloc.h>
typedef unsigned long word;
static uint32_t code[1<<20];
static word sites[16], __arm_text_base, __arm_text_size, allocs, bytes, released;
static __thread word a2x_native_lr;
unsigned a64_code_gen;
#define A2X_GUEST_BASE 0x100000000UL
#define A2X_GUEST_LEN 0x260000000UL
static const void *a2x_code_view(word a) {return (const void *)a;}
static void *track(void *p) {
    assert(p);
    __atomic_add_fetch(&bytes, malloc_size(p), __ATOMIC_RELAXED);
    __atomic_add_fetch(&allocs, 1, __ATOMIC_RELAXED);
    return p;
}
#define malloc(n) track(malloc(n))
#define calloc(n,s) track(calloc(n,s))
#define free(p) do {__atomic_add_fetch(&released, 1, __ATOMIC_RELAXED); free(p);} while(0)
#include "section.inc"
#undef malloc
#undef calloc
#undef free

static void test(word lr, int packed) {
    word src[65], out[65];
    for(int i=0;i<65;i++) src[i]=0x12345678abcdef01UL+i;
    a2x_native_lr=lr;
    for(int swift=0;swift<2;swift++) {
        int width=swift?64:16;
        memset(out,0xaa,sizeof out);
        if(swift) assert(a2x_stk_relay(lr,(word)src,out,width)==packed);
        else __arm2x86_stack_args((word)src,out);
        assert(out[width]==0xaaaaaaaaaaaaaaaaUL);
        if(!packed) {
            for(int i=0;i<width;i++) assert(out[i]==(swift?0xaaaaaaaaaaaaaaaaUL:src[i]));
        } else {
            assert(out[0]==0xabcdef01 && out[1]==0x12345678);
            for(int i=2;i<width;i++) assert(out[i]==src[i-1]);
        }
    }
}
static void *worker(void *arg) {
    for(unsigned i=0;i<25000;i++) {
        unsigned idx=(i+(word)arg)%16;
        test(sites[idx],idx%2);
    }
    return 0;
}
int main(void) {
    __arm_text_base=(word)code;
    __arm_text_size=sizeof code;
    int count=0;
    // Force wrap-around: these addresses all hash to the last slot.
    for(int i=4;i<(1<<20) && count<16;i++) {
        word lr=(word)&code[i];
        if((((lr>>2)*0x9E3779B97F4A7C15UL)>>(64-A2X_STK_BITS))!=A2X_STK_SITES-1) continue;
        code[i-4]=0xd65f03c0; // ret
        code[i-3]=(count%2)?0xb90003e0:0xd503201f; // str w0,[sp] or nop
        code[i-2]=(count%2)?0xb90007e1:0xd503201f; // str w1,[sp,#4] or nop
        code[i-1]=0x94000000; // bl
        sites[count++]=lr;
    }
    assert(count==16);
    for(unsigned i=0;i<100000;i++) test(sites[i%16],i%2);
    printf("100000 C + 100000 Swift: allocations=%lu frees=%lu allocated_bytes=%lu\n",allocs,released,bytes);
    assert(!allocs && !released);
    test(0,0); test(0xdead5a2cbeefUL,0); test(sites[1]+2,0); test((word)code-4,0);
    word out[16]; memset(out,0x55,sizeof out);
    assert(!a2x_stk_relay(sites[1],0,out,16) && out[0]==0x5555555555555555UL);
    __arm2x86_stack_args(0,out);
    for(int i=0;i<16;i++) assert(out[i]==0);
    assert(sizeof a2x_stk_site <= 1024*1024);
    struct a2x_stk_layout scratch;
    const struct a2x_stk_layout *old=a2x_stk_lookup(sites[1],&scratch);
    assert(old!=&scratch && !old->plain);
    assert(a2x_stk_lookup(sites[15],&scratch)==&scratch);
    ((uint32_t*)sites[1])[-2]=((uint32_t*)sites[1])[-3]=0xd503201f;
    ++a64_code_gen;
    test(sites[1],0);
    assert(!old->plain && old->n==2);
    ((uint32_t*)sites[1])[-3]=0xb90003e0;
    ((uint32_t*)sites[1])[-2]=0xb90007e1;
    ++a64_code_gen;
    memset(a2x_stk_site,0,sizeof a2x_stk_site);
    a2x_stk_site[A2X_STK_SITES-1].lr=1; // Simulate an interrupted publisher.
    pthread_t threads[8];
    for(word i=0;i<8;i++) assert(!pthread_create(&threads[i],0,worker,(void*)i));
    for(int i=0;i<8;i++) assert(!pthread_join(threads[i],0));
    assert(!allocs && !released && a2x_stk_site[A2X_STK_SITES-1].lr==1);
    printf("generation change, held reader, busy slot, wrap-around, 8 threads x 25000 pairs PASS; table=%zu bytes\n",sizeof a2x_stk_site);
    puts("PASS");
}
