/* Exercise the real native dispatcher entirely in this process: no Mach send,
 * service port, privileged message or filesystem mutation is involved. */
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <mach/mig.h>
#include <mach/mig_errors.h>
#include <mach/ndr.h>
struct Reply {
    mach_msg_header_t head;
    NDR_record_t ndr;
    kern_return_t code;
    uint64_t value;
};
#define VALUE UINT64_C(0x123456789abcdef0)
#ifdef NATIVE_MIG_PROBE
#define NATIVE_PROBE
#include "block-boundary.c"
#include <dlfcn.h>
__attribute__((constructor)) static void load_metadata(void) {
    assert(dlopen("/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/"
                  "Metadata.framework/Versions/A/Metadata",
                  RTLD_LAZY | RTLD_GLOBAL));
}
static void native_stub(mach_msg_header_t *in, mach_msg_header_t *out) {
    struct Reply *reply = (void *)out;
    reply->code = 0;
    reply->value = VALUE + in->msgh_id;
    reply->head.msgh_size = sizeof *reply;
}
mig_stub_routine_t ProbeNativeStub(void) { return native_stub; }
#else
extern void FaultProbeBegin(void);
extern unsigned FaultProbeEnd(void);
extern mig_stub_routine_t ProbeNativeStub(void);
struct Chain {
    mig_subsystem_t subsystem;
    uint32_t maxsize, padding;
    struct Chain *next;
};
struct Subsystem {
    mig_server_routine_t server;
    mach_msg_id_t start, end;
    mach_msg_size_t maxsize;
    vm_address_t reserved;
    struct routine_descriptor routine[4];
};
_Static_assert(offsetof(struct Subsystem, routine) == offsetof(struct mig_subsystem, routine), "MIG layout");
_Static_assert(sizeof(struct routine_descriptor) == 40 && sizeof(struct Chain) == 24, "64-bit ABI");
extern uint32_t mach_msg_dispatch_chain_init(struct Chain *);
extern boolean_t mach_msg_dispatch(mach_msg_header_t *, mach_msg_header_t *, struct Chain *);
static unsigned direct_calls, fallback_calls, server_calls;
static mig_stub_routine_t native_callback;
static void direct_stub(mach_msg_header_t *in, mach_msg_header_t *out) {
    struct Reply *reply = (void *)out;
    direct_calls++;
    reply->code = 0;
    reply->value = VALUE + in->msgh_id;
    reply->head.msgh_size = sizeof *reply;
}
static void fallback_stub(mach_msg_header_t *in, mach_msg_header_t *out) {
    struct Reply *reply = (void *)out;
    fallback_calls++;
    reply->code = 0;
    reply->value = VALUE + in->msgh_id;
    reply->head.msgh_size = sizeof *reply;
}
static mig_stub_routine_t select_stub(mach_msg_header_t *in) {
    server_calls++;
    if (in->msgh_id == 1001)
        return fallback_stub;
    if (in->msgh_id == 1003)
        return native_callback;
    return NULL;
}
static kern_return_t unused_implementation(void) { return 17; }
static void check(struct Chain *chain, int id, int handled) {
    mach_msg_header_t request = {.msgh_size = sizeof request, .msgh_id = id};
    struct Reply reply;
    memset(&reply, 0xa5, sizeof reply);
    assert(mach_msg_dispatch(&request, &reply.head, chain) == handled);
    assert(reply.head.msgh_id == id + 100);
    if (handled) {
        assert(reply.head.msgh_size == sizeof reply && reply.code == 0 && reply.value == VALUE + id);
    } else
        assert(reply.code == MIG_BAD_ID);
}
int main(void) {
    native_callback = ProbeNativeStub();
    assert(native_callback);
    struct Subsystem first = {
        .server = select_stub, .start = 1000, .end = 1004, .maxsize = 64, .reserved = 0x1234};
    struct Subsystem second = {.start = 2000, .end = 2001, .maxsize = 96, .reserved = 0x5678};
    first.routine[0] = (struct routine_descriptor){.impl_routine = unused_implementation,
                                                   .stub_routine = direct_stub,
                                                   .argc = 7,
                                                   .descr_count = 0,
                                                   .max_reply_msg = 64};
    second.routine[0].stub_routine = native_callback;
    struct Chain tail = {.subsystem = (void *)&second}, head = {.subsystem = (void *)&first, .next = &tail};
    FaultProbeBegin();
    assert(mach_msg_dispatch_chain_init(NULL) == 0);
    assert(mach_msg_dispatch_chain_init(&head) == 96 && head.maxsize == 96 && tail.maxsize == 96);
    mig_server_routine_t server = first.server;
    mig_stub_routine_t stub = first.routine[0].stub_routine;
    assert(mach_msg_dispatch_chain_init(&head) == 96 && first.server == server &&
           first.routine[0].stub_routine == stub);
    assert(head.subsystem == (void *)&first && head.next == &tail && tail.subsystem == (void *)&second &&
           !tail.next);
    assert(first.start == 1000 && first.end == 1004 && first.maxsize == 64 && first.reserved == 0x1234);
    assert(first.routine[0].impl_routine == unused_implementation && first.routine[0].argc == 7 &&
           first.routine[0].max_reply_msg == 64);
    assert(!first.routine[1].stub_routine && second.routine[0].stub_routine == native_callback);
    for (unsigned i = 0; i < 50; i++) {
        check(&head, 1000, 1);
        check(&head, 1001, 1);
        check(&head, 1002, 0);
        check(&head, 1003, 1);
        check(&head, 2000, 1);
        check(&head, 999, 0);
        check(NULL, 1000, 0);
    }
    unsigned faults = FaultProbeEnd();
    printf("MIG dispatch: direct=%u fallback=%u server=%u recoverable_faults=%u\n", direct_calls,
           fallback_calls, server_calls, faults);
    fflush(stdout);
    assert(direct_calls == 50 && fallback_calls == 50 && server_calls == 150 && faults == 0);
    puts("PASS: native MIG dispatcher, direct and returned callbacks, NULL/native results, unchanged table "
         "policy and identity");
}
#endif
