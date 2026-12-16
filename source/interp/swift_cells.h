/* A resolved Swift layout stores an absolute function pointer, often in
   a dynamically instantiated record. These pointers do not pass through
   the normal argument bridge. Only recognize the x86_64 Swift call sites
   whose register use and value-witness signatures were checked on 26B123. */
#include <sys/sysctl.h>

enum a2x_cell_kind {
    CELL_NONE, CELL_RELATIVE, CELL_SINGLE, CELL_MULTI, CELL_MULTI_REG,
    CELL_GET_R15, CELL_GET_R12, CELL_STORE_R12, CELL_HASH_RESIZE, CELL_HASH_FIND, CELL_EQUAL_FIND,
    CELL_DESTROY, CELL_KEYPATH_COPY, CELL_ITERATOR_NEXT
};
static int g_swift_layout_known;
static unsigned g_swift_cell_n;
static unsigned long g_swift_hashable, g_swift_equatable;

static void a2x_swift_layout_init(void) {
#if defined(__x86_64__) && defined(A2X_SWIFT_CELLS)
    char version[32];
    size_t size = sizeof version;
    g_swift_layout_known = sysctlbyname("kern.osversion", version, &size, NULL, 0) == 0
        && size == sizeof("26B123") && !memcmp(version, "26B123", size);
#endif
}

/* Called with the return PC already attributed to libswiftCore. Require
   both the enclosing function and the exact call form. The return offset
   is relative to that function, independent of the shared cache slide. */
static int a2x_swift_cell_kind(const Dl_info *di, unsigned long ret) {
    const char *s = di->dli_sname;
    const unsigned char *pc = (const unsigned char *)ret;
    unsigned long delta = ret - (unsigned long)di->dli_saddr;
    if (g_swift_layout_known && di->dli_saddr && delta >= 5) {
#if A2X_SLOTS && defined(A2X_SWIFT_CELLS)
        if (delta == 12 && !strcmp(s, "$ss21_ClosureBasedIteratorV4nextxSgyF")
            && ret >= g_swc_lo + 12 && ret < g_swc_hi && g_swc_hi - ret >= 8
            && !memcmp(pc - 12, "\x55\x48\x89\xe5\x41\x55\x50\x49\x89\xf5\xff\xd7"
                                "\x48\x83\xc4\x08\x41\x5d\x5d\xc3", 20)) return CELL_ITERATOR_NEXT;
#endif
        /* This swift_release_dealloc implementation loads metadata from the
           object, copies the object to swiftself, and calls metadata[-2]. */
        if (!strcmp(s, "_swift_release_dealloc") && delta == 0x10
            && !memcmp(pc - 9, "\x48\x8b\x07\x49\x89\xfd\xff\x50\xf0", 9)) return CELL_DESTROY;
        /* The key-path projection helper tail-calls initializeWithCopy.
           Several unrelated helpers return to the same PC. Check the
           helper's loads and tail jump here, then prove the exact slot. */
        if (!strcmp(s, "swift_getAtKeyPath") && delta == 0xf
            && ret < g_swc_hi && g_swc_hi - ret >= 0x28c
            && !memcmp(pc - 8, "\x49\x89\xf5\xe8\x11\0\0\0", 8)
            && !memcmp(pc + 0x2b, "\x49\x8b\x75\0\x48\x8b\x96\x88\0\0\0\x48\x8b\x5a\xf8", 15)
            && !memcmp(pc + 0x26d, "\x48\x8b\x43\x10", 4)
            && !memcmp(pc + 0x28a, "\xff\xe0", 2)) return CELL_KEYPATH_COPY;
        if (strstr(s, "singlePayloadEnumFNResolved") && (delta == 0x2b || delta == 0x39)
            && !memcmp(pc-2, "\xff\x10", 2)) return CELL_SINGLE;
        if (strstr(s, "multiPayloadEnumFNResolved")) {
            if (delta == 0x46 && !memcmp(pc-2, "\xff\x10", 2)) return CELL_MULTI;
            if (delta == 0x51 && !memcmp(pc-2, "\xff\xd1", 2)) return CELL_MULTI_REG;
        }
        if (!strcmp(s, "$sSNsSxRzSZ6StrideRpzrlE5IndexOwxxTm") && delta == 0x21
            && !memcmp(pc-4, "\x41\xff\x57\x30", 4)) return CELL_GET_R15;
        if (!strcmp(s, "$sSNsSxRzSZ6StrideRpzrlE5IndexOwcpTm")) {
            if (delta == 0x29 && !memcmp(pc-5, "\x41\xff\x54\x24\x30", 5)) return CELL_GET_R12;
            if (delta == 0x6f && !memcmp(pc-5, "\x41\xff\x54\x24\x38", 5)) return CELL_STORE_R12;
        }
        if (!strcmp(s, "$ss17_NativeDictionaryV20_copyOrMoveAndResize8capacity12moveElementsySi_SbtF")
            && delta == 0x226 && !memcmp(pc-5, "\x41\xff\x54\x24\x20", 5)) return CELL_HASH_RESIZE;
        if (!strcmp(s, "$ss22__RawDictionaryStorageC4findys10_HashTableV6BucketV6bucket_Sb5foundtxSHRzlF")
            && delta == 0x1e && !memcmp(pc-3, "\xff\x52\x20", 3)) return CELL_HASH_FIND;
        if (!strcmp(s, "$ss22__RawDictionaryStorageC4find_9hashValues10_HashTableV6BucketV6bucket_Sb5foundtx_SitSHRzlF")
            && delta == 0xaa && !memcmp(pc-3, "\xff\x51\x08", 3)) return CELL_EQUAL_FIND;
    }
    return strstr(s, "PayloadEnumFN") ? CELL_RELATIVE : CELL_NONE;
}

static int stop_rd(unsigned long, unsigned long *);

/* Resolve the witness table's protocol descriptor. A conformance is
   four-byte aligned and its first word can reference the descriptor
   directly or via a pointer in the image's import table. */
static int a2x_swift_protocol(unsigned long table, unsigned long expected) {
    unsigned long conformance;
    if (!expected || !stop_rd(table, &conformance) || !conformance || (conformance & 3)) return 0;
    int32_t relative;
    mach_vm_size_t size = 0;
    if (mach_vm_read_overwrite(mach_task_self(), conformance, sizeof relative,
                               (mach_vm_address_t)&relative, &size) != KERN_SUCCESS
        || size != sizeof relative || !relative) return 0;
    unsigned long ref = conformance + (long)(relative & ~1);
    if ((relative & 1) && !stop_rd(ref, &ref)) return 0;
    return ref == expected;
}

#if A2X_SLOTS && defined(A2X_SWIFT_CELLS)
/* A closure-based iterator stores (code, context) in a private box.
   The next() witness tail calls a nonthrowing indirect-result closure.
   Only convert its code field, and only if both native frames and the
   complete path from the box to the closure can be established. */
static unsigned long a2x_iterator_slot(const _STRUCT_X86_THREAD_STATE64 *ss, unsigned long tgt) {
    unsigned long fp = ss->__rbp, ret, cell, box, type, offset, context;
    if (!ss->__rax || ss->__rdi != tgt || ss->__rsi != ss->__r13
        || fp < 24 || fp > ~0UL - 32 || fp - ss->__rsp != 24
        || !stop_rd(fp + 8, &ret) || ret < g_swc_lo + 26 || ret >= g_swc_hi
        || g_swc_hi - ret < 8) return 0;
    /* _IteratorBox.next saves the box in its frame, then obtains the
       iterator using its metadata field offset. The witness tail call
       preserves that pointer in r13, which the inner frame saves. */
    static const unsigned char box_next[] = {
        0x55,0x48,0x89,0xe5,0x41,0x55,0x50,0x49,0x8b,0x4d,0x00,0x4c,0x03,0x69,0x78,
        0x48,0x8b,0x79,0x68,0x48,0x8b,0x71,0x70,0xff,0x56,0x10,0x48,0x83,0xc4,0x08,
        0x41,0x5d,0x5d,0xc3
    };
    if (memcmp((const void *)(ret - 26), box_next, sizeof box_next)
        || !stop_rd(fp, &type) || type != fp + 32
        || !stop_rd(fp + 24, &box) || !box || (box & 7)
        || !stop_rd(fp - 8, &cell) || cell < box || cell - box != 16
        || cell > ~0UL - 8 || (cell & 7)
        || !stop_rd(box, &type) || !type || type > ~0UL - 0x78
        || !stop_rd(type + 0x78, &offset) || offset != cell - box
        || !stop_rd(cell + 8, &context) || context != ss->__r13) return 0;
    return cell;
}
#endif

/* The fault path has already checked the exact guest function entry.
   For resolved enum tags, rax and the layout reader must name the same
   slot, with the expected tag kind in the preceding layout word.
   For value witnesses, validate the table against the type metadata
   argument before selecting getEnumTagSinglePayload (6) or
   storeEnumTagSinglePayload (7). */
static unsigned long a2x_swift_slot(int kind, const _STRUCT_X86_THREAD_STATE64 *ss, unsigned long tgt) {
    unsigned long word;
#if A2X_SLOTS && defined(A2X_SWIFT_CELLS)
    if (kind == CELL_ITERATOR_NEXT) return a2x_iterator_slot(ss, tgt);
#endif
    if (kind == CELL_KEYPATH_COPY) {
        unsigned long key, type = ss->__rdx, witnesses;
        if (ss->__rax != tgt || !ss->__rdi || !ss->__rsi || type < 8 || (type & 7)
            || !stop_rd(ss->__r13, &key) || !key || key > ~0UL - 0x88
            || !stop_rd(key + 0x88, &word) || word != type
            || !stop_rd(type - 8, &witnesses) || !witnesses || witnesses > ~0UL - 16
            || !stop_rd(witnesses + 16, &word) || word != tgt) return 0;
        return witnesses + 16;
    }
    if (kind == CELL_DESTROY) {
        unsigned long object = ss->__rdi, metadata = ss->__rax;
        if (metadata < 16 || (metadata & 7) || !object || object != ss->__r13
            || !stop_rd(object, &word) || word != metadata) return 0;
        return metadata - 16;
    }
    if (kind == CELL_SINGLE || kind == CELL_MULTI || kind == CELL_MULTI_REG) {
        unsigned long cell = ss->__rax;
        if (kind == CELL_MULTI_REG && ss->__rcx != tgt) return 0;
        if (cell < 8 || (cell & 7) || !stop_rd(ss->__rsi, &word) || word != cell
            || !stop_rd(cell - 8, &word) || (word >> 56) != (kind == CELL_SINGLE ? 18 : 21)) return 0;
        return cell;
    }
    /* Dictionary resizing passes the Hashable table in rdx and r12.
       The key's type is in rsi. The seed is the first argument and
       swiftself holds the key. Preserve the full Swift calling convention. */
    if (kind == CELL_HASH_RESIZE || kind == CELL_HASH_FIND) {
        unsigned long table = ss->__rdx;
        if (kind == CELL_HASH_RESIZE && ss->__r12 != table) return 0;
        if (!table || table > ~0UL - 32 || !a2x_swift_protocol(table, g_swift_hashable)) return 0;
        return table + 32;
    }
    if (kind == CELL_EQUAL_FIND) {
        unsigned long table = ss->__rcx;
        if (!table || table > ~0UL - 8 || !ss->__rax || ss->__rax > ~0UL - 8
            || !stop_rd(ss->__rax + 8, &word) || word != table
            || !a2x_swift_protocol(table, g_swift_equatable)) return 0;
        return table + 8;
    }
    unsigned long table = kind == CELL_GET_R15 ? ss->__r15 : ss->__r12;
    unsigned long meta = kind == CELL_STORE_R12 ? ss->__rcx : ss->__rdx;
    if (!table || (table & 7) || table > ~0UL - 56 || meta < 8
        || !stop_rd(meta - 8, &word) || word != table) return 0;
    switch (kind) {
        case CELL_GET_R15: case CELL_GET_R12: return table + 48;
        case CELL_STORE_R12: return table + 56;
        default: return 0;
    }
}

/* Only a private, already writable data slot in the translated process.
   Never change page permissions. Another thread may already have installed
   the canonical callback while this thread was entering the interpreter. */
static void a2x_swift_cell_redirect(int kind, const _STRUCT_X86_THREAD_STATE64 *ss, unsigned long tgt) {
    /* Iterator storage is owned by one short-lived box. It reuses the
       existing canonical callback and consumes no metadata cache entry. */
    if (kind != CELL_ITERATOR_NEXT && g_swift_cell_n >= 8192) return;
    unsigned long cell = a2x_swift_slot(kind, ss, tgt);
    if (!cell || (cell & 7) || cell > ~0UL - 8) return;
    if (cell >= A2X_GUEST_BASE && cell < A2X_GUEST_BASE + A2X_GUEST_LEN
        && (!guest_mapped(cell, 8) || !a2x_pg_sealed
            || a2x_pg_sealed[(cell - A2X_GUEST_BASE) >> A2X_PG_SHIFT])) return;
    mach_vm_address_t start = cell;
    mach_vm_size_t size = 0;
    mach_port_t object = MACH_PORT_NULL;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    kern_return_t kr = mach_vm_region(mach_task_self(), &start, &size, VM_REGION_BASIC_INFO_64,
                                     (vm_region_info_t)&info, &count, &object);
    if (MACH_PORT_VALID(object)) mach_port_deallocate(mach_task_self(), object);
    if (kr != KERN_SUCCESS || start > cell || size < 8 || cell - start > size - 8
        || info.shared || info.protection != (VM_PROT_READ | VM_PROT_WRITE)) return;
    unsigned long *slot = (unsigned long *)cell;
    if (__atomic_load_n(slot, __ATOMIC_ACQUIRE) != tgt) return;
    unsigned long cb = __arm2x86_cb(tgt);
    if (cb && cb != tgt && __atomic_compare_exchange_n(slot, &tgt, cb, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
        if (kind != CELL_ITERATOR_NEXT) g_swift_cell_n++;
    }
}
