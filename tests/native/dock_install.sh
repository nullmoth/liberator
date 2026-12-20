#!/bin/bash
# Exercise only the kit's DockHelper staging function, with a disposable
# signing fixture and a recording stand-in for the installer's add().
set -euo pipefail
NM_WORK=$1
HERE="$NM_WORK/kit"
mkdir -p "$HERE/a2x"
cp "$NM_WORK/dispatch" "$HERE/a2x/a2xhost-mac.unsigned"
sed -n '/^install_dock_host() {/,/^}/p' ../../kit/system/install-system.sh >"$NM_WORK/stage"
source "$NM_WORK/stage"
die() { echo "$*" >&2; exit 1; }
r() {
    case "$1" in
        /System/Library/CoreServices/Dock.app/Contents/XPCServices/DockHelper.xpc/Contents/MacOS/DockHelper)
            echo "$guest_file" ;;
        *) echo "$NM_WORK$1" ;;
    esac
}
add() {
    [[ "$1" == 755 && "$3" == /usr/libexec/a2x/hosts/DockHelper-26B123/a2xhost-mac ]] || die "bad destination"
    cp "$2" "$NM_WORK/staged"
}
guest_file="$NM_WORK/absent"
install_dock_host
[[ ! -e "$NM_WORK/staged" ]]
guest_file="$NM_WORK/dispatch"
install_dock_host
[[ ! -e "$NM_WORK/staged" ]]
guest_file=/System/Library/CoreServices/Dock.app/Contents/XPCServices/DockHelper.xpc/Contents/MacOS/DockHelper
install_dock_host
/usr/bin/codesign --verify --strict "$NM_WORK/staged"
/usr/bin/codesign -d --entitlements - --xml "$NM_WORK/staged" >"$NM_WORK/entitlements"
[[ ! -s "$NM_WORK/entitlements" ]]
echo "PASS DockHelper staging, exact match and empty entitlements"
