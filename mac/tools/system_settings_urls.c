// Look up handlers without launching the apps or changing any defaults.
#include <CoreServices/CoreServices.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static bool is_system_settings(CFURLRef app) {
    if (!app)
        return false;
    CFStringRef path = CFURLCopyFileSystemPath(app, kCFURLPOSIXPathStyle);
    if (!path)
        return false;
    bool matches = CFEqual(path, CFSTR("/System/Applications/System Settings.app"));
    CFRelease(path);
    return matches;
}

static bool check_handler(const char *address, bool expect_settings) {
    CFURLRef url = CFURLCreateWithBytes(NULL, (const UInt8 *)address, strlen(address), kCFStringEncodingUTF8, NULL);
    if (!url)
        return false;
    CFErrorRef error = NULL;
    CFURLRef app = LSCopyDefaultApplicationURLForURL(url, kLSRolesAll, &error);
    CFArrayRef candidates = LSCopyApplicationURLsForURL(url, kLSRolesAll);
    CFIndex count = candidates ? CFArrayGetCount(candidates) : 0;
    bool matches = expect_settings ? is_system_settings(app) : app != NULL;
    bool ok = matches && count > 0 && !error;
    printf("%s error=%ld candidates=%ld %s\n", address, error ? CFErrorGetCode(error) : 0, count, ok ? "PASS" : "FAIL");
    if (app)
        CFRelease(app);
    if (error)
        CFRelease(error);
    if (candidates)
        CFRelease(candidates);
    CFRelease(url);
    return ok;
}

int main(void) {
    bool about = check_handler("x-apple.systempreferences:com.apple.SystemProfiler.AboutExtension", true);
    bool update = check_handler("x-apple.systempreferences:com.apple.Software-Update-Settings.extension", true);
    bool navigation = check_handler("settings-navigation://", true);
    bool https = check_handler("https://example.invalid/", false);

    // The bundle lookup alone succeeded in the translated client during the failure.
    CFErrorRef error = NULL;
    CFArrayRef apps = LSCopyApplicationURLsForBundleIdentifier(CFSTR("com.apple.systempreferences"), &error);
    CFIndex count = apps ? CFArrayGetCount(apps) : 0;
    bool found = false;
    for (CFIndex i = 0; i < count; ++i) {
        if (is_system_settings(CFArrayGetValueAtIndex(apps, i)))
            found = true;
    }
    printf("com.apple.systempreferences error=%ld locations=%ld SystemSettings=%s\n", error ? CFErrorGetCode(error) : 0,
           count, found ? "yes" : "no");
    bool ok = about && update && navigation && https && found && !error;
    if (apps)
        CFRelease(apps);
    if (error)
        CFRelease(error);
    return ok ? 0 : 1;
}
