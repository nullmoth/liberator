#!/bin/bash
# Check the affected desktop account before refreshing a single registration.
set -u -o pipefail

host=/usr/libexec/a2x/a2xhost-mac
registrar=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
app='/System/Applications/System Settings.app'

dump_bundles() {
    # A translated client can find the bundle by ID even when the URL has no handler.
    /usr/bin/arch -x86_64 "$registrar" -dump Bundle
}

registration() {
    # The A2X slice gate adds the Intel bit (0x8) when the app is registered.
    dump_bundles | LC_ALL=C /usr/bin/awk '
        /^---/ { target = 0 }
        /^path:/ {
            target = /^path:[[:space:]]+\/System\/Applications\/System Settings[.]app[[:space:]]+\(0x/
            if (target) records++
        }
        target && /^identifier:/ { id = $2 }
        target && /^claimed schemes:/ { claims = /[[:space:],]x-apple[.]systempreferences:([[:space:],]|$)/ }
        target && /^slices:/ { mask = $NF }
        target && /^item flags:/ {
            application = /[[:space:]]application([[:space:]]|$)/
            unsupported = /[[:space:]]unsupported-format([[:space:]]|$)/
        }
        END {
            if (records != 1 || id != "com.apple.systempreferences" || !claims || !application) print "unknown"
            else if (unsupported && mask == "(0000000000020100)") print "stale"
            else if (!unsupported && mask == "(0000000000020108)") print "compatible"
            else print "unknown"
        }'
}

check_settings() {
    local state
    if ! state=$(registration); then
        echo "Could not read the LaunchServices registration." >&2
        return 2
    fi
    case "$state" in
        compatible) echo "System Settings already has the A2X registration."; return 0 ;;
        stale) echo "LaunchServices marks System Settings as unsupported." ;;
        *) echo "Unrecognized System Settings registration. Nothing changed." >&2; return 2 ;;
    esac

    if [[ ${1:-} != --apply ]]; then
        echo "Run again with --apply to refresh this registration."
        return 1
    fi
    if ! "$host" "$registrar" -f -v "$app"; then
        echo "Failed to register System Settings through A2X." >&2
        return 1
    fi
    if ! state=$(registration) || [[ $state != compatible ]]; then
        echo "Could not verify the refreshed System Settings registration." >&2
        return 1
    fi
    echo "Registration refreshed. Check About This Mac > More Info."
}

main() {
    if [[ $# -gt 1 || ( $# -eq 1 && $1 != --apply ) ]]; then
        echo "Usage: $0 [--apply]" >&2
        return 2
    fi
    if [[ $EUID == 0 || $EUID != "$(/usr/bin/stat -f %u /dev/console)" ]]; then
        echo "Run from the affected desktop account without sudo." >&2
        return 2
    fi
    if [[ $(/usr/bin/sw_vers -buildVersion) != 26B123 || ! -x $host || ! -x $registrar ]]; then
        echo "Requires macOS 27.2 build 26B123 with A2X and lsregister." >&2
        return 2
    fi
    check_settings "$@"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
