#!/bin/bash
# Native DockHelper cold-start checks for Intel macOS 27.2 (26B123).
# This never starts or stops the system Dock or its service.
set -eo pipefail
if [[ $(sw_vers -buildVersion) != 26B123 ]]; then
    echo "The two positive DockHelper slice checks require macOS build 26B123." >&2
    exit 2
fi
sdk=${HOST_SDK:-$(xcrun --sdk macosx --show-sdk-path)}
cc_flags=(-O2 -isysroot "$sdk" -mmacosx-version-min=27.2)
if [[ -n "$HOST_LD_DIR" ]]; then
    ld_flags=(--ld-path="$HOST_LD_DIR/ld")
fi
# Optional on machines whose default Metal device is provided by NVMTL.
translator=$NVMTL_DOCK_TRANSLATOR
if [[ -n "$translator" && "$translator" != /* ]]; then translator="$PWD/$translator"; fi
cd "$(dirname "$0")"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/dock-test.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT

clang -arch x86_64 "${cc_flags[@]}" "${ld_flags[@]}" -Wall -Wextra -Werror dock_slice.c -o "$tmp/slice"
"$tmp/slice"
clang -arch x86_64 "${cc_flags[@]}" "${ld_flags[@]}" -Wall -Wextra -Werror dock_dispatch.c -o "$tmp/dispatch"
"$tmp/dispatch"

# Supply inert definitions for the generated bridge declarations.
interp=../../source/interp
awk '/^extern void / { sub(/^extern /,""); sub(/;$/, " {}"); print }' "$interp/rf_table.h" >"$tmp/stubs.c"
clang -arch x86_64 "${cc_flags[@]}" "${ld_flags[@]}" -Wall -Wextra -Werror \
    -I "$interp" dock_bind.c "$tmp/stubs.c" -o "$tmp/bind"
"$tmp/bind"
bash dock_install.sh "$tmp"

clang -arch x86_64 "${cc_flags[@]}" "${ld_flags[@]}" -Wall -Wextra -Werror -fobjc-arc \
    dock_metal.m -framework Foundation -framework Metal -o "$tmp/metal"
"$tmp/metal" first
"$tmp/metal" race

clang -arch x86_64 "${cc_flags[@]}" "${ld_flags[@]}" -Wall -Wextra -Werror -fobjc-arc \
    dock_peer.m -framework AppKit -framework Metal -o "$tmp/peer"
for mode in normal early race; do
    "$tmp/peer" "$mode" | awk '/service stubs = \{/ { stubs = 1; next }
        stubs && /}/ { stubs = 0 }
        stubs { print $1 }' | LC_ALL=C sort >"$tmp/$mode.stubs"
done
grep -Fxq com.apple.SetStoreUpdateService "$tmp/normal.stubs"
grep -Fxq com.apple.WritingTools.xpc.WritingToolsViewService "$tmp/normal.stubs"
cmp "$tmp/normal.stubs" "$tmp/early.stubs"
cmp "$tmp/normal.stubs" "$tmp/race.stubs"
echo "PASS DockHelper XPC service lists match for early and concurrent registration"

clang -arch x86_64 "${cc_flags[@]}" "${ld_flags[@]}" -Wall -Wextra -Werror -fobjc-arc \
    dock_frame.m -framework Foundation -o "$tmp/frame"
"$tmp/frame"

if [[ -n "$translator" ]]; then
    clang -arch x86_64 "${cc_flags[@]}" "${ld_flags[@]}" -Wall -Wextra -Werror -fobjc-arc \
        dock_lowering.m -framework Metal -framework Foundation -o "$tmp/lowering"
    "$tmp/lowering" "$translator"
fi
