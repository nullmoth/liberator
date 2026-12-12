#!/bin/bash
# Build one Archive Utility host in a staging directory. No installation.
# Usage: stock27/hosts/mkarchivehost.sh <output hosts directory>
set -euo pipefail
out=${1:?output hosts directory}
root=$(cd "$(dirname "$0")/../.." && pwd)
app="/System/Library/CoreServices/Applications/Archive Utility.app"
guest="$app/Contents/MacOS/Archive Utility"
helper="$app/Contents/XPCServices/AUHelperService.xpc/Contents/MacOS/AUHelperService"
[[ $(sw_vers -buildVersion) == 26B123 && -x "$helper" ]] || {
    echo "Expected Archive Utility with AUHelperService on 26B123" >&2
    exit 1
}
codesign --verify --strict "$app"
work=$(mktemp -d "${TMPDIR:-/tmp}/archive-host.XXXXXXXX")
trap 'rm -rf "$work"' EXIT

# Use the same raw entitlements key as a2x_one_exec. Keep the guest's sandbox
# entitlement intact. secinit also needs the app's Info.plist at exec time.
cc -I"$root/source/interp" "$root/stock27/hosts/a2xentkey.c" -o "$work/key"
key=$("$work/key" "$guest" | cut -d ' ' -f1)
[[ "$key" == 2d61164737f3267b ]] || { echo "Unexpected Archive Utility key: $key" >&2; exit 1; }
"$work/key" -x "$guest" > "$work/ent.plist"
plutil -lint "$work/ent.plist"
dest="$out/$key"
[[ ! -e "$dest" && ! -L "$dest" ]] || { echo "Already exists: $dest" >&2; exit 1; }

# Both table generators write into the source directory. Isolate this build.
cp -R "$root/source/interp" "$work/"
cp "$root"/source/translator/xlat{,2}.py "$work/"
export ARM2X86_SRC="$root/source/translator" A2X_SHIP=1
host="$work/a2xhost-mac"
/bin/bash "$work/interp/mkhost-mac3.sh" "$host" --archive-utility
codesign -f -s - -i .a2xhost-mac --entitlements "$work/ent.plist" "$host"
codesign --verify --strict "$host"
mkdir -p "$out"
mkdir "$dest"
mv "$host" "$dest/a2xhost-mac"
echo "Staged $dest/a2xhost-mac"
