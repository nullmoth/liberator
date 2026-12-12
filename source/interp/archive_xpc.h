#ifndef A2X_ARCHIVE_XPC_H
#define A2X_ARCHIVE_XPC_H

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define AU_APP "/System/Library/CoreServices/Applications/Archive Utility.app"

static inline int a2x_archive_guest(const char *path)
{
    return path && !strcmp(path, AU_APP "/Contents/MacOS/Archive Utility");
}

/* CFProcessPath identifies the guest to Foundation. The XPC domain still
   originates at the standalone interpreter, so AUHelperService lookup fails
   with ESRCH. Register the enclosing bundle before the guest initializes. */
static inline int a2x_archive_xpc_services(void)
{
    void (*add_bundle)(const char *, uint64_t) = dlsym(RTLD_DEFAULT, "xpc_add_bundle");
    if (!add_bundle) {
        fputs("[host] Archive Utility: xpc_add_bundle unavailable\n", stderr);
        return 0;
    }
    if (access(AU_APP "/Contents/XPCServices/AUHelperService.xpc/Contents/MacOS/AUHelperService", X_OK)) {
        perror("[host] AUHelperService");
        return 0;
    }
    add_bundle(AU_APP, 0);
    return 1;
}

#undef AU_APP
#endif
