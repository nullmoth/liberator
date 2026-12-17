// SPDX-License-Identifier: BSD-3-Clause
#ifndef LIBERATOR_SANDBOX_APPROVAL_QUERY_H
#define LIBERATOR_SANDBOX_APPROVAL_QUERY_H

// macOS 27.2 x86_64, sandbox_query_approval_policy_for_path. Only this
// SB_CHECK form supplies the category buffer and its in/out size at words
// 8 and 9. Other callers can have as few as three words.
static inline int sb_is_path_approval_query(const uint64_t a[7])
{
    return a[3] == 1 && a[5] == 0x10000001ULL;
}

static inline int sb_empty_approval_category(user_addr_t arg)
{
    struct { user_addr_t buffer, length; } category;
    if (copyin(arg + 8 * sizeof(uint64_t), &category, sizeof category)) return EFAULT;
    if (!category.buffer || !category.length) return EFAULT;

    // Leaving the caller's capacity here makes libsandbox return a non-null
    // empty string. Quick Look treats it as an unknown protected category.
    const uint64_t bytes_written = 0;
    return copyout(&bytes_written, category.length, sizeof bytes_written);
}

#endif
