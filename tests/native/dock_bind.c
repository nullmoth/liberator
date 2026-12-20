#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Replace only the helper's dlsym call. This gives the test deterministic
   success, miss/retry, bucket collision, and per-instance cases. */
void *bindcheck_dlsym(void *handle, const char *name);
#define dlsym bindcheck_dlsym
#include "dock_bind.h"
#undef dlsym

struct resolver_state {
    unsigned calls;
    int retry_ready;
};

static struct resolver_state resolver;
static int success_value, retry_value, collision_a_value, collision_b_value, instance_value;

void *bindcheck_dlsym(void *handle, const char *name)
{
    assert(handle == RTLD_DEFAULT);
    assert(name != NULL);
    ++resolver.calls;
    if (!strcmp(name, "bindcheck_success")) return &success_value;
    if (!strcmp(name, "bindcheck_retry")) return resolver.retry_ready ? &retry_value : NULL;
    if (!strcmp(name, "bindcheck_collision_a")) return &collision_a_value;
    if (!strcmp(name, "bindcheck_collision_b")) return &collision_b_value;
    if (!strcmp(name, "bindcheck_instance")) return &instance_value;
    return NULL;
}

static void check_rf_table(void)
{
    _Static_assert(sizeof A64_RF_TABLE / sizeof A64_RF_TABLE[0] == A64_RF_TABLE_N,
                   "rf-table count must match its array");

    for (unsigned i = 0; i < A64_RF_TABLE_N; ++i) {
        assert(A64_RF_TABLE[i].sym != NULL);
        assert(A64_RF_TABLE[i].fn != NULL);
        if (i) assert(strcmp(A64_RF_TABLE[i - 1].sym, A64_RF_TABLE[i].sym) < 0);
        assert(a2x_dock_rf_index(A64_RF_TABLE[i].sym) == i);
    }

    const char before[] = "\x01";
    const char after[] = "\x7f";
    assert(strcmp(before, A64_RF_TABLE[0].sym) < 0);
    assert(strcmp(after, A64_RF_TABLE[A64_RF_TABLE_N - 1].sym) > 0);
    assert(a2x_dock_rf_index("") == A64_RF_TABLE_N);
    assert(a2x_dock_rf_index(before) == A64_RF_TABLE_N);
    assert(a2x_dock_rf_index(after) == A64_RF_TABLE_N);

    /* Every open interval has a deterministic absent name: append a control
       byte to the left entry. RF names are printable ASCII, so this sorts
       after left and before right, including when left is a prefix of right. */
    char gap[1024];
    for (unsigned i = 1; i < A64_RF_TABLE_N; ++i) {
        const char *left = A64_RF_TABLE[i - 1].sym;
        const char *right = A64_RF_TABLE[i].sym;
        size_t n = strlen(left);
        assert(n + 2 <= sizeof gap);
        memcpy(gap, left, n);
        gap[n] = '\x01';
        gap[n + 1] = '\0';
        assert(strcmp(left, gap) < 0);
        assert(strcmp(gap, right) < 0);
        assert(a2x_dock_rf_index(gap) == A64_RF_TABLE_N);
    }
}

static void check_flat_success_and_retry(void)
{
    struct a2x_dock_bind b = {0};
    resolver = (struct resolver_state){0};
    assert(a2x_dock_flat(&b, "bindcheck_success") == &success_value);
    assert(resolver.calls == 1);
    assert(a2x_dock_flat(&b, "bindcheck_success") == &success_value);
    assert(resolver.calls == 1); /* successful flat lookups are cached */

    struct a2x_dock_bind retry = {0};
    resolver = (struct resolver_state){0};
    assert(a2x_dock_flat(&retry, "bindcheck_retry") == NULL);
    assert(resolver.calls == 1);
    resolver.retry_ready = 1;
    assert(a2x_dock_flat(&retry, "bindcheck_retry") == &retry_value);
    assert(resolver.calls == 2); /* a miss did not occupy the cache */
    assert(a2x_dock_flat(&retry, "bindcheck_retry") == &retry_value);
    assert(resolver.calls == 2);
}

static void check_collision_and_instance_isolation(void)
{
    char names[2][512] = { "bindcheck_collision_a", "bindcheck_collision_b" };
    assert((uintptr_t)names[0] % 512u == (uintptr_t)names[1] % 512u);

    struct a2x_dock_bind collision = {0};
    resolver = (struct resolver_state){0};
    assert(a2x_dock_flat(&collision, names[0]) == &collision_a_value);
    assert(a2x_dock_flat(&collision, names[1]) == &collision_b_value);
    assert(resolver.calls == 2);
    assert(a2x_dock_flat(&collision, names[1]) == &collision_b_value);
    assert(resolver.calls == 2);
    assert(a2x_dock_flat(&collision, names[0]) == &collision_a_value);
    assert(resolver.calls == 3); /* collision evicted, never returned stale data */
    assert(a2x_dock_flat(&collision, names[0]) == &collision_a_value);
    assert(resolver.calls == 3);
    assert(a2x_dock_flat(&collision, names[1]) == &collision_b_value);
    assert(resolver.calls == 4);

    struct a2x_dock_bind first = {0}, second = {0};
    resolver = (struct resolver_state){0};
    static const char instance_name[] = "bindcheck_instance";
    assert(a2x_dock_flat(&first, instance_name) == &instance_value);
    assert(resolver.calls == 1);
    assert(a2x_dock_flat(&second, instance_name) == &instance_value);
    assert(resolver.calls == 2); /* each bind walk has its own flat cache */
    assert(a2x_dock_flat(&first, instance_name) == &instance_value);
    assert(a2x_dock_flat(&second, instance_name) == &instance_value);
    assert(resolver.calls == 2);
}

int main(void)
{
    check_rf_table();
    check_flat_success_and_retry();
    check_collision_and_instance_isolation();
    printf("PASS dock bind: %u sorted RF names, all hits and interval/boundary misses, flat cache cases\n",
           A64_RF_TABLE_N);
    return 0;
}
