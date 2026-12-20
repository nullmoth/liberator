/* Run the real guest scan against the system binary. Vary only the host
   installation probes. Never launch the guest or write under /usr. */
#include <assert.h>
#include "../../source/interp/a2x_flavour.h"
#include "../../source/interp/a2x_setid.h"

static const char dedicated[] = "/usr/libexec/a2x/hosts/DockHelper-26B123/a2xhost-mac";
static const char common[] = "/usr/libexec/a2x/hosts/cbf29ce484222325/a2xhost-mac";
static int installed, trusted, redirected, common_installed;

static int probe_path(const char *path, char out[PATH_MAX]) {
    assert(!strcmp(path, dedicated));
    strlcpy(out, redirected ? common : path, PATH_MAX);
    return trusted;
}

static int probe_access(const char *path, int mode) {
    assert(mode == X_OK);
    if (!strcmp(path, common)) return common_installed ? 0 : -1;
    assert(!strcmp(path, dedicated));
    return installed ? 0 : -1;
}

#define main dispatcher_main
#define access probe_access
#define a2x_setid_trusted_path probe_path
#include "../../source/interp/a2xdispatch.c"
#undef a2x_setid_trusted_path
#undef access
#undef main

static void expect_host(const char *expected) {
    assert(guest_is_catalyst(A2X_DOCK_HELPER_PATH) == 0);
    assert(!strcmp(own_host, expected));
}

int main(void) {
    expect_host("");
    installed = 1;
    expect_host("");
    trusted = redirected = 1;
    expect_host("");
    redirected = 0;
    expect_host(dedicated);
    common_installed = 1;
    expect_host(common);
    installed = common_installed = 0;
    expect_host("");
    puts("PASS optional DockHelper host selection and fallback");
}
