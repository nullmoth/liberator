// clang -arch arm64 -O2 window_drag_table.c window_drag_table.s -o /tmp/drag_table
// Run with the WindowManager host. The generic host is the high-fault control.
#include <stdint.h>
#include <sys/resource.h>
#include <stdio.h>
#include <time.h>
extern int table_dispatch(uint64_t);
extern int other_table(void);
extern int outside_index(void);
extern int64_t signed_word(int32_t *, uint64_t);
int main(void) {
    const int expect[]={11,27,13,79,101,11,11,11};
    if (other_table()!=27 || outside_index()!=13 || table_dispatch(UINT64_MAX)!=11) return 3;
    int32_t w[4]={-55,-345,117,234};
    for (int j=0;j<64;j++) {
        w[j&3]=(int32_t)(j*j-1098);
        if (signed_word(w,j&3)!=w[j&3]) return 4;
        if (table_dispatch(j&7)!=expect[j&7]) return 5;
    }
    long sum=0;
    struct rusage a,b;
    getrusage(RUSAGE_SELF,&a);
    uint64_t t=clock_gettime_nsec_np(CLOCK_MONOTONIC);
    for (int i=0;i<8192;i++) sum+=table_dispatch(i&7);
    t=clock_gettime_nsec_np(CLOCK_MONOTONIC)-t;
    getrusage(RUSAGE_SELF,&b);
    printf("switch calls=8192 sum=%ld faults=%ld ns=%llu\n",sum,b.ru_minflt-a.ru_minflt,(unsigned long long)t);
    if (sum != (11+27+13+79+101+11+11+11)*1024L) return 6;
    return b.ru_minflt-a.ru_minflt < 1000 ? 0 : 7;
}
