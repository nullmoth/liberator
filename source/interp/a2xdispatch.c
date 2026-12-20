/* a2xdispatch — the single interpreter the kernel exec hook substitutes.
 *
 * WHY THIS EXISTS AT ALL. The kernel redirect can name exactly ONE interpreter path, and the
 *    arm64 host's platform is a LINK-TIME property it cannot change at runtime: dyld refuses
 *    /System/iOSSupport frameworks to a process whose own LC_BUILD_VERSION platform is MACOS, so a
 *    Mac Catalyst guest needs a macabi-platform host. MEASURED 2026-, and the reverse is NOT
 *    symmetric — the Catalyst host is not a superset:
 *
 *      app      macOS host   Catalyst host
 *      Chess    alive        alive
 *      Photos   alive        rc=134 (named ObjC-bridge abort)
 *
 *    So "just always use the Catalyst host" costs working apps. This picks per guest instead.
 *
 * THE DISCRIMINATOR IS THE GUEST'S OWN BYTES, NEVER A LIST. A hard-coded list of "the Catalyst
 *    apps" poisoned two whole sweeps on 2026-it ran four plain-macOS apps on the Catalyst
 *    host and missed nine real Catalyst apps. The test is the presence of the literal
 *    "/System/iOSSupport" in the Mach-O, which was validated in both directions across 11 apps.
 *
 * IT ALSO SETS CFProcessPath. A hosted guest's process executable is the interpreter, which is
 *    not inside a bundle, so [[NSBundle mainBundle] bundleIdentifier] is nil and UIKit asserts
 *    'Invalid parameter not satisfying: bundleIdentifier' in
 *    -[UISApplicationState initForCurrentApplication]. CoreFoundation derives the main bundle from
 *    the process path and honours CFProcessPath, so exporting it gives the guest its own bundle,
 *    identifier and name. MEASURED: the assertion disappears in all five Catalyst apps and the
 *    process renames itself ("Maps application main() started").
 *
 * One exec, not two chained interpreters: this dispatcher execs the host directly, so the kernel
 *    sees a normal x86_64 exec of a thin binary and the activator iteration limit (3) is untouched.
 *
 * IT MUST STAY THIN x86_64. The kernel reaches it on pass 3 of exec_activate_image (fat guest
 *    header, our redirect, the host); a fat interpreter would need a fourth pass and the exec would
 *    fail with EBADEXEC on exactly the guests a fat file covers.
 *
 * ON ANY FAILURE IT SAYS WHY ON stderr AND EXITS NON-ZERO. A dispatcher that silently falls back
 *    to the wrong host would show up as an app-specific bug days later.
 */
#include "a2x_setid.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <stdio.h>
#include <mach/mach.h>

#define HOST_DIR  "/usr/libexec/a2x"
#define HOST_CAT  HOST_DIR "/a2xhost-cat"
#define HOST_MAC  HOST_DIR "/a2xhost-mac"
#define NEEDLE    "/System/iOSSupport"
#if !A2X_SHIP
#define LAB_DIR   "/Library/NullMoth/a2x/lab"
/* a lab host is used only when it is a regular file owned by root and not writable by anyone else */
static const char *lab_host(const char *ship) {
    static char b[256];
    const char *base = strrchr(ship, '/');
    snprintf(b, sizeof b, "%s%s", LAB_DIR, base ? base : "/a2xhost-mac");
    struct stat st;
    if (stat(b, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 022)) return b;
    return ship;
}
#endif

#include "dock_route.h"
/* Scan the whole file for the needle. memmem is in libSystem, and the guest is mapped read-only
 * and never executed here, so this cannot run guest code. Returns -1 when the file is unreadable,
 * which is reported rather than guessed around. */
static char own_host[96];
static int guest_is_catalyst(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) { close(fd); return -1; }
    size_t len = (size_t)st.st_size;
    void *m = mmap(0, len, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return -1;
    int hit = memmem(m, len, NEEDLE, sizeof NEEDLE - 1) != 0;
    own_host[0] = 0;
    if (!hit) a2x_mac_host(own_host, path, m, len);
    munmap(m, len);
    return hit;
}

/* In the shipped flavour the detailed lines above are not built; one reason line per failure is. */
#if A2X_SHIP
static void stop_line(const char *m) { ssize_t r = write(2, m, strlen(m)); (void)r; }
#else
#define stop_line(m) ((void)0)
#endif

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "a2xdispatch: usage: %s <arm64 binary> [args...]\n", argv[0]);
        return 2;
    }
    const char *guest = argv[1];
    /* A set-id program (sudo, su, ...) runs this with its effective IDs and the caller's environment and path:
       the caller's knobs go, and only the set-id program itself, a root-owned file in root-owned folders, runs
       (a2x_setid.h). */
    static char guest_rp[PATH_MAX];
    int setid = a2x_setid_process();
    if (setid) {
        if (!a2x_setid_choose_guest(argc, argv, guest_rp)) {
            fprintf(stderr, "a2xdispatch: refusing to run set-id %s: not the set-id program, or not a root-owned file in root-owned folders\n", guest);
            return 126;
        }
        guest = guest_rp;
        argv[1] = guest_rp;
    }

    int cat = guest_is_catalyst(guest);
    if (cat < 0) {
        fprintf(stderr, "a2xdispatch: cannot read the guest %s: %s\n", guest, strerror(errno));
        stop_line("FATAL: the program to run could not be read\n");
        return 3;
    }
    const char *host = cat ? HOST_CAT : HOST_MAC;

    /* The guest's own path, so CoreFoundation builds the guest's bundle and not the host's. */
    if (setenv("CFProcessPath", guest, 1) != 0) {
        fprintf(stderr, "a2xdispatch: setenv CFProcessPath failed: %s\n", strerror(errno));
        stop_line("FATAL: the environment could not be set up\n");
        return 4;
    }

    if (A2X_DBGENV("A2XDISPATCH_TRACE"))
        fprintf(stderr, "a2xdispatch: %s -> %s (catalyst=%d)\n", guest, host, cat);

    /* The app's OWN argv goes to the host: [guest, original args...]. The guest path rides in A2X_GUEST.
     * WAS execv(host, [host, guest, args...]): Foundation snapshots argv before the host's main runs, so
     *    the app saw [app, app] and AppKit opened its own executable as a document at finishLaunching —
     *    a SIGSEGV in LSCopyKindStringForTypeInfo for Stickies and System Information (2/2 each). */
    if (setenv("A2X_GUEST", guest, 1) != 0) {
        fprintf(stderr, "a2xdispatch: setenv A2X_GUEST failed: %s\n", strerror(errno));
        stop_line("FATAL: the environment could not be set up\n");
        return 4;
    }
#if !A2X_SHIP
    host = lab_host(host);
#endif
#if !A2X_SHIP
    if (getppid() == 1) { mach_port_t tb = 0; task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &tb);
      char lp[64]; snprintf(lp, sizeof lp, "/private/var/tmp/xplog-%d.txt", (int)getpid());
      FILE *lf = fopen(lp, "a"); if (lf) { audit_token_t at; mach_msg_type_number_t ac = TASK_AUDIT_TOKEN_COUNT; task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&at, &ac); fprintf(lf, "disp-bootstrap task %#x argv2 %s pidversion %u\n", tb, argv[2] ? argv[2] : "-", at.val[7]); fclose(lf); } }
#endif
    /* Set-id: the host trusts no variable, A2X_GUEST included, and takes the program from its argv[1]; so it gets the
       kernel's shape [launcher, program, args...] and runs the program in its own process (no own-entitlement copy). */
    if (setid) { unsetenv("A2X_GUEST"); execv(host, argv); }
    else if (own_host[0] && host[0] == '/' && !strcmp(host, HOST_MAC)) execv(own_host, argv + 1);   /* else the general host */
    if (!setid) execv(host, argv + 1);
    fprintf(stderr, "a2xdispatch: execv %s failed: %s\n", host, strerror(errno));
    stop_line("FATAL: the interpreter could not be started\n");
    return 5;
}
