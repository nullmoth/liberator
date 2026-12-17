// SPDX-License-Identifier: BSD-3-Clause
// clang -std=c11 -Wall -Wextra -Werror approval_query.c -o approval_query
// Exercise the macOS 27.2 path-query layout in a bounded memory fixture.
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint64_t user_addr_t;
static uint64_t words[10], length;
static unsigned reads, writes, readable;
static unsigned char data[128];

static int copyin(user_addr_t from, void *dest, size_t len)
{
    reads++;
    assert(from == (uintptr_t)&words[8] && len == 2 * sizeof(uint64_t));
    if (readable < 10) return EFAULT;
    memcpy(dest, &words[8], len);
    return 0;
}

static int copyout(const void *src, user_addr_t to, size_t len)
{
    writes++;
    if (to != (uintptr_t)&length || len != sizeof(length)) return EFAULT;
    memcpy(&length, src, len);
    return 0;
}

#include "../../source/sandbox/approval_query.h"

static void check(uint64_t filter, uint64_t flags, unsigned available,
                  user_addr_t buf, user_addr_t size, int expected, unsigned in, unsigned out)
{
    uint64_t saved[10] = {1, 2, 3, filter, 4, flags, 0, 0, buf, size};
    memcpy(words, saved, sizeof(words));
    reads = writes = 0;
    readable = available;
    length = sizeof(data);
    memset(data, 0x5a, sizeof(data));
    int error = sb_is_path_approval_query(words) ? sb_empty_approval_category((uintptr_t)words) : 0;
    assert(error == expected);
    assert(reads == in && writes == out);
    assert(length == (out && !expected ? 0 : sizeof(data)));
    assert(!memcmp(saved, words, sizeof(words)));
    for (size_t i = 0; i < sizeof(data); ++i) assert(data[i] == 0x5a);
}

int main(void)
{
    const user_addr_t b = (uintptr_t)data, n = (uintptr_t)&length;
    const uint64_t query = 0x10000001;
    check(1, query, 10, b, n, 0, 1, 1);
    check(1, 1, 7, b, n, 0, 0, 0);             // ordinary path check
    check(0, 0, 3, 0, 0, 0, 0, 0);             // short prefix with zero-filled tail
    check(2, query, 7, b, n, 0, 0, 0);
    check(1, 0x40000001, 7, b, n, 0, 0, 0);
    check(1, query, 9, b, n, EFAULT, 1, 0);
    check(1, query, 10, 0, n, EFAULT, 1, 0);
    check(1, query, 10, b, 0, EFAULT, 1, 0);
    check(1, query, 10, b, 1, EFAULT, 1, 1);
    puts("approval query: 9 cases passed");
    return 0;
}
