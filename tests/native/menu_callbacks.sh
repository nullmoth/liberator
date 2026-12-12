#!/bin/bash
# Intel macOS 27.2 (26B123). Run with an absolute path to an A2X host
# built by A2X_APP_PROFILE=MenuBarAgent bash source/interp/mkhost-mac3.sh ...
# For A2X_APP_PROFILE=ControlCenter, pass ControlCenter as the second
# argument to include the offscreen SwiftUI and mutating key path tests.
set -e
host=${1:?path to a menu profile host}
guests=(swift_dictionary swift_witness swift_keypath menu_views menu_witnesses)
case "${2:-MenuBarAgent}" in
    MenuBarAgent) ;;
    ControlCenter) guests+=(control_environment control_enum) ;;
    *) echo "Expected MenuBarAgent or ControlCenter" >&2; exit 2 ;;
esac
src=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
sdk=${HOST_SDK:-$(xcrun --show-sdk-path)}
clang=${CC:-clang}
swift=${SWIFTC:-swiftc}
ldflags=()
if [[ -n "${HOST_LD_DIR:-}" ]]; then
    ldflags=(-B"$HOST_LD_DIR" -fuse-ld="$HOST_LD_DIR/ld")
fi

"$clang" -O2 -arch x86_64 -isysroot "$sdk" "${ldflags[@]}" \
    "$src/swift_stack_tail.c" "$src/../../source/interp/swift_door.s" -o "$out/tail"
"$out/tail"

if [[ "${2:-MenuBarAgent}" == MenuBarAgent ]]; then
    interp="$src/../../source/interp"
    "$clang" -O2 -arch x86_64 -isysroot "$sdk" "${ldflags[@]}" -Wl,-dead_strip \
        -DA2X_SLOTS=1 -DA2X_SWIFT_CELLS=1 -include "$interp/a2x_flavour.h" -I "$interp" \
        "$src/menu_branches.c" "$interp/a64slot.c" "$interp/a64_all.c" -o "$out/branches"
    for option in {0..7}; do "$out/branches" "$option"; done
fi

export SWIFT_DETERMINISTIC_HASHING=1
for arch in x86_64 arm64 arm64e; do
    target="$arch-apple-macosx27.2"
    flags=()
    if [[ "$arch" == arm64e ]]; then flags=(-D CHECK_BOUND_WITNESSES); fi
    "$clang" -O2 -target "$target" -isysroot "$sdk" "${ldflags[@]}" \
        "$src/swift_cells.c" -L"$sdk/usr/lib/swift" -lswiftCore -o "$out/cells-$arch"
    for test in "${guests[@]}"; do
        extra=()
        opts=()
        if [[ "$test" == menu_views ]]; then
            extra=("$src/menu_views.m" -framework Foundation)
        elif [[ "$test" == menu_witnesses && "${2:-}" == ControlCenter ]]; then
            "$swift" -O -target "$target" -sdk "$sdk" -parse-as-library -module-name MenuSettings \
                -module-cache-path "$out/modules" -emit-module -emit-module-path "$out/MenuSettings.swiftmodule" \
                -emit-object "$src/menu_settings.swift" -o "$out/settings.o"
            opts=(-D CHECK_CONTROL_CENTER -I "$out")
            extra=("$out/settings.o" -framework SwiftUI -framework Foundation)
        elif [[ "$test" == control_environment ]]; then
            extra=(-framework SwiftUI -framework Foundation)
        fi
        "$swift" -O -target "$target" -sdk "$sdk" -parse-as-library "${flags[@]}" "${opts[@]}" \
            -module-cache-path "$out/modules" -emit-object "$src/$test.swift" -o "$out/$test.o"
        "$clang" -target "$target" -isysroot "$sdk" "${ldflags[@]}" \
            "$out/$test.o" "${extra[@]}" -L"$sdk/usr/lib/swift" -lswiftCore -o "$out/$test-$arch"
    done
    for test in cells "${guests[@]}"; do
        if [[ "$arch" == x86_64 ]]; then
            "$out/$test-$arch"
        else
            for slots in 0 1; do
                echo "$test $arch slots=$slots"
                ARM2X86_SLOTS=$slots "$host" "$out/$test-$arch"
            done
        fi
    done
done
