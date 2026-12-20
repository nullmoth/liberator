/* Exercise the real two by-value bridges with a local provider. The test never
   opens an index. Each worker uses Spotlight's own thread initializer. */
#include <assert.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
typedef unsigned long Word;
typedef struct { int (*run)(int); } Opaque;
typedef struct {
    int (*open_fn)(const char *, int, ...);
    int (*unlink_fn)(const char *);
    int (*rename_fn)(const char *, const char *);
} Callbacks;
_Static_assert(sizeof(Callbacks) == 24, "file callback ABI");

/* The table is retained separately from the by-value file operations. */
typedef struct { uint64_t word[12]; } Counts;
_Static_assert(sizeof(Counts) == 96, "sync count ABI");
typedef struct {
    int (*sync)(void *, int, Counts);
    int (*pre_sync)(void *, Counts);
    Word reserved_first;
    void (*dispose)(void *);
    Word reserved[2];
    void (*hold_imports)(void *);
    void (*resume_imports)(void *);
    unsigned (*assert_power)(void *, const char *, int, const char *);
    void (*release_power)(void *, unsigned, const char *, int, const char *);
    Word remaining[8];
    void *context;
} IndexCallbacks;
_Static_assert(sizeof(IndexCallbacks) == 0x98, "index callback ABI");

static Counts sample(Word tag) {
    Counts value;
    for (unsigned i=0; i<12; ++i) value.word[i] = (0x12345678abcdefULL + i) ^ (tag << 48);
    return value;
}

enum { WORKERS = 16 };
#ifdef NATIVE_INDEX_PROVIDER
#include "spotlight_worker.h"

static Callbacks saved[2];
static IndexCallbacks *tables[2];
static _Atomic unsigned bad, mode_errors;
static int late_registration;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ready = PTHREAD_COND_INITIALIZER;
static unsigned arrived;
/* SIGetMaxTransactionID starts by calling makeThreadId even on a previously
   active worker. Exercise that initialization without a real index handle. */
int SIGetMaxTransactionID(Word value) {
    assert(value == 123);
    initialize_worker();
    return 42;
}
static const Opaque *opaque;
static void *worker(void *arg) {
    unsigned i = *(unsigned *)arg;
    Callbacks f = saved[i % 2];
    int first = i % 3;
    if (!late_registration) initialize_worker();
    /* Force cold-start contention before the first guest entry. */
    pthread_mutex_lock(&lock);
    if (++arrived == WORKERS) pthread_cond_broadcast(&ready);
    else while (arrived < WORKERS) pthread_cond_wait(&ready, &lock);
    pthread_mutex_unlock(&lock);
    /* Any member can be the first native-to-guest call on a new worker. */
    if (first == 1 && f.unlink_fn("c") != 11) bad++;
    if (first == 2 && f.rename_fn("d", "e") != 12) bad++;
    if (f.open_fn("a", O_RDONLY) != 9) bad++;
    if (f.open_fn("b", O_CREAT | O_RDWR, 0641) != 0641) mode_errors++;
    if (first != 1 && f.unlink_fn("c") != 11) bad++;
    if (first != 2 && f.rename_fn("d", "e") != 12) bad++;
    /* Invoke retained callbacks in syncIndex order after registration returns. */
    IndexCallbacks *table = tables[i % 2];
    Counts input = sample(i % 2 + 1);
    unsigned token = table->assert_power(table->context, "index.c", 2299, "syncIndex");
    if (token != 0x80000001u + i % 2) bad++;
    table->hold_imports(table->context);
    if (table->pre_sync(table->context, input) != 111) bad++;
    if (table->sync(table->context, i + 2, input) != (int)i + 113) bad++;
    table->resume_imports(table->context);
    table->release_power(table->context, token, "index.c", 2752, "syncIndex");
    /* The provider can call another function held in an opaque context
       after a bridged entry. A2X first sees its address at fault time. */
    if (opaque && opaque->run(17) != 18) bad++;
    return NULL;
}
int SIOpenIndex(Word a, Word b, Word c, Word d, Word e, Word f, Callbacks cb, IndexCallbacks *g, Word h, Word i) {
    assert(a==1 && b==2 && c==3 && d==4 && e==5 && f==6 && g && h==8 && i==9);
    tables[0] = g;
    saved[0] = cb;
    return 31;
}
int SICreateNewIndex(Word a, Word b, Word c, Word d, Word e, Callbacks cb, IndexCallbacks *f, Word g, Word h) {
    assert(a==1 && b==2 && c==3 && d==4 && e==5 && f && g==7 && h==8);
    tables[1] = f;
    saved[1] = cb;
    return 32;
}
void DisposeIndexCallbacks(void) {
    for (unsigned i = 0; i < 2; ++i) {
        IndexCallbacks *table = tables[i];
        tables[i] = NULL;
        table->dispose(table);
    }
}
int RunIndexCallbacks(const Opaque *ctx, int late) {
    late_registration = late;
    opaque = ctx;
    assert(!memcmp(saved, saved + 1, sizeof(Callbacks)));
    load_spotlight_worker();
    unsigned start = current_tokens();
    pthread_t threads[WORKERS];
    unsigned indices[WORKERS];
    arrived = 0;
    for (unsigned i = 0; i < WORKERS; ++i) {
        indices[i] = i;
        assert(!pthread_create(&threads[i], NULL, worker, &indices[i]));
    }
    for (int i = 0; i < WORKERS; ++i) assert(!pthread_join(threads[i], NULL));
    unsigned end = current_tokens();
    printf("workers=%d opaque=%d late=%d errors=%u mode_errors=%u tokens_before=%u tokens_after=%u\n",
           WORKERS, !!opaque, late, bad, mode_errors, start, end);
    return bad || mode_errors || start != end;
}
#else
extern int SIOpenIndex(Word, Word, Word, Word, Word, Word, Callbacks, IndexCallbacks *, Word, Word);
extern int SICreateNewIndex(Word, Word, Word, Word, Word, Callbacks, IndexCallbacks *, Word, Word);
extern void DisposeIndexCallbacks(void);
extern int RunIndexCallbacks(const Opaque *, int);
extern int SIGetMaxTransactionID(Word);
static int late_registration;
static int next(int v) { return v + 1; }
static int test_open(const char *name, int flags, ...) {
    if (late_registration && SIGetMaxTransactionID(123) != 42) return -1;
    if (!(flags & O_CREAT)) return *name == 'a' ? 9 : -1;
    va_list args;
    va_start(args, flags);
    int mode = va_arg(args, int);
    va_end(args);
    return *name == 'b' ? mode : -1;
}
static int test_unlink(const char *path) { return *path == 'c' ? 11 : -1; }
static int test_rename(const char *from, const char *to) { return *from == 'd' && *to == 'e' ? 12 : -1; }
static _Atomic unsigned holds[2], resumes[2], releases[2];
static unsigned test_assert_power(void *ctx, const char *file, int line, const char *function) {
    assert(!strcmp(file, "index.c") && line == 2299 && !strcmp(function, "syncIndex"));
    return 0x80000000u | (unsigned)*(Word *)ctx;
}
static void test_release_power(void *ctx, unsigned token, const char *file, int line, const char *function) {
    unsigned tag = (unsigned)*(Word *)ctx;
    assert(tag >= 1 && tag <= 2 && token == (0x80000000u | tag));
    assert(!strcmp(file, "index.c") && line == 2752 && !strcmp(function, "syncIndex"));
    releases[tag - 1]++;
}
static IndexCallbacks *owned_tables[2];
static unsigned disposed;
static void test_dispose(void *argument) {
    IndexCallbacks *table = argument;
    unsigned i = *(const Word *)table->context - 1;
    assert(i < 2 && owned_tables[i] == table);
    owned_tables[i] = NULL;
    ++disposed;
    free(table);
}
static void test_hold(void *ctx) { holds[*(Word *)ctx - 1]++; }
static void test_resume(void *ctx) { resumes[*(Word *)ctx - 1]++; }
static int test_pre_sync(void *ctx, Counts input) {
    Counts expected = sample(*(Word *)ctx);
    return memcmp(&expected, &input, sizeof expected) == 0 ? 111 : -100;
}
static int test_sync(void *ctx, int reason, Counts input) {
    return test_pre_sync(ctx, input) + reason;
}
int main(void) {
    const Callbacks f = {test_open, test_unlink, test_rename};
    Word tags[] = {1, 2};
    IndexCallbacks *open = malloc(sizeof *open);
    IndexCallbacks *create = malloc(sizeof *create);
    assert(open && create);
    *open = (IndexCallbacks){.sync = test_sync, .pre_sync = test_pre_sync,
                             .dispose = test_dispose, .reserved = {0, 123},
                             .hold_imports = test_hold, .resume_imports = test_resume,
                             .assert_power = test_assert_power, .release_power = test_release_power,
                             .context = tags};
    *create = *open;
    create->context = tags + 1;
    owned_tables[0] = open;
    owned_tables[1] = create;
    assert(SIOpenIndex(1,2,3,4,5,6,f,open,8,9) == 31);
    assert(SICreateNewIndex(1,2,3,4,5,f,create,7,8) == 32);
    assert(open->context == tags && create->context == tags + 1);
#ifdef __arm64__
    /* A raw guest address can still run via fault recovery. Require a bridge. */
    if (open->hold_imports == test_hold || open->resume_imports == test_resume ||
        create->hold_imports == test_hold || create->resume_imports == test_resume) {
        puts("unbridged import callback");
        return 1;
    }
    if (open->assert_power == test_assert_power || open->release_power == test_release_power ||
        create->assert_power == test_assert_power || create->release_power == test_release_power) {
        puts("unbridged sync power callback");
        return 1;
    }
    if (open->dispose == test_dispose || create->dispose == test_dispose) {
        puts("unbridged index disposal callback");
        return 1;
    }
#else
    assert(open->hold_imports == test_hold && open->resume_imports == test_resume);
    assert(create->hold_imports == test_hold && create->resume_imports == test_resume);
    assert(open->assert_power == test_assert_power && open->release_power == test_release_power);
    assert(create->assert_power == test_assert_power && create->release_power == test_release_power);
    assert(open->dispose == test_dispose && create->dispose == test_dispose);
#endif
    assert(open->reserved[1] == 123 && create->reserved[1] == 123);
    /* A repeated registration must preserve the retained callback addresses. */
    IndexCallbacks saved = *open;
    assert(SIOpenIndex(1,2,3,4,5,6,f,open,8,9) == 31);
    assert(!memcmp(&saved, open, sizeof saved));
    const Opaque ctx = { next };
    if (RunIndexCallbacks(&ctx, 0) || RunIndexCallbacks(NULL, 0)) return 1;
    late_registration = 1;
    if (RunIndexCallbacks(&ctx, 1)) return 1;
    for (unsigned i=0; i<2; ++i)
        assert(holds[i] == 3 * WORKERS / 2 && resumes[i] == holds[i] && releases[i] == holds[i]);
    DisposeIndexCallbacks();
    assert(disposed == 2 && !owned_tables[0] && !owned_tables[1]);
    puts("PASS: Spotlight file callbacks preserve variadic mode and leave no task identity tokens");
}
#endif
