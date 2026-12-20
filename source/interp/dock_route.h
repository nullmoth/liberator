#ifndef A2X_DOCK_ROUTE_H
#define A2X_DOCK_ROUTE_H

#include "dock_slice.h"
#include "a2x_setid.h"
#include "ent_key.h"
#include <unistd.h>

/* Both launchers must choose the host before exec. The kernel processes
   the entire signature before the interpreter can run any guest code.
   Keep the normal per-key host first. Never install an empty-key host on
   behalf of DockHelper as that key is shared with unrelated programs. */
static inline void a2x_mac_host(char out[96], const char *guest, const void *file, size_t size) {
    const unsigned char *xml;
    size_t len;
    char key[17];
    out[0] = 0;
    if (!a2x_ent_blob(file, size, &xml, &len)) return;
    a2x_ent_key(xml, len, key);
    snprintf(out, 96, "/usr/libexec/a2x/hosts/%s/a2xhost-mac", key);
    if (access(out, X_OK) == 0) return;
    out[0] = 0;
    if (len || !a2x_dock_helper_file_26b123(guest, file, size)) return;

    static const char dock[] = "/usr/libexec/a2x/hosts/DockHelper-26B123/a2xhost-mac";
    char resolved[PATH_MAX];
    if (a2x_setid_trusted_path(dock, resolved) && !strcmp(dock, resolved) && access(dock, X_OK) == 0)
        strlcpy(out, dock, 96);
}
#endif
