/* Inspect this process's service domain without extracting a document. */
#include "../../source/interp/archive_xpc.h"

extern void xpc_init_services(void);

static int has_helper(void)
{
    char command[80], line[1024];
    snprintf(command, sizeof command, "/bin/launchctl print pid/%d", getpid());
    FILE *fp = popen(command, "r");
    if (!fp) return -1;
    int found = 0;
    while (fgets(line, sizeof line, fp)) {
        if (!strcmp(line + strspn(line, " \t"), "com.apple.archiveutility.auhelperservice\n"))
            found = 1;
    }
    int failed = ferror(fp);
    return pclose(fp) || failed ? -1 : found;
}

int main(void)
{
    const char *guest = "/System/Library/CoreServices/Applications/Archive Utility.app/Contents/MacOS/Archive Utility";
    if (!a2x_archive_guest(guest) || a2x_archive_guest(NULL) ||
        a2x_archive_guest("/Applications/Archive Utility.app/Contents/MacOS/Archive Utility") ||
        a2x_archive_guest("/usr/bin/true"))
        return 1;
    xpc_init_services();
    if (has_helper() != 0) return 2;
    if (!a2x_archive_xpc_services() || has_helper() != 1) return 3;
    puts("AUHelperService registered in the standalone process domain");
    return 0;
}
