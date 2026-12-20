/* Count this process's own identity-token send rights. Each test runs
   in its own process with SpotlightIndex's real thread initialization. */
#pragma once
#include <assert.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <pthread.h>

static unsigned count_tokens(ipc_info_object_type_t kind) {
    mach_port_name_array_t names;
    mach_port_type_array_t types;
    mach_msg_type_number_t n, nt;
    mach_port_t self = mach_task_self();
    assert(!mach_port_names(self, &names, &n, &types, &nt) && n == nt);
    unsigned count = 0;
    for (unsigned i = 0; i < n; i++) {
        if (!(types[i] & MACH_PORT_TYPE_SEND)) continue;
        ipc_info_object_type_t k;
        mach_vm_address_t addr;
        if (!mach_port_kobject(self, names[i], &k, &addr) && k == kind) count++;
    }
    vm_deallocate(self, (vm_address_t)names, n * sizeof(*names));
    vm_deallocate(self, (vm_address_t)types, nt * sizeof(*types));
    return count;
}

static void (*initialize_worker)(void);

static void load_spotlight_worker(void) {
    if (initialize_worker) return;
    void *si = dlopen("/System/Library/PrivateFrameworks/SpotlightIndex.framework/SpotlightIndex",
                      RTLD_LAZY | RTLD_LOCAL);
    assert(si);
    initialize_worker = dlsym(si, "makeThreadId");
    assert(initialize_worker);
}

static unsigned current_tokens(void) {
    /* Classify this process's own send rights without hardcoding an XNU type number. */
    mach_port_t self = mach_task_self();
    task_id_token_t token;
    ipc_info_object_type_t kind;
    mach_vm_address_t addr;
    assert(!task_create_identity_token(self, &token));
    assert(!mach_port_kobject(self, token, &kind, &addr) && kind);
    assert(!mach_port_deallocate(self, token));
    return count_tokens(kind);
}
