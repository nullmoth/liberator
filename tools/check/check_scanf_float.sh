#!/bin/bash
# Run on an Intel Mac with a built A2X host as the first argument.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
host=${1:?usage: check_scanf_float.sh /path/to/a2xhost-mac}
host=$(cd "$(dirname "$host")" && pwd)/$(basename "$host")
cc=${CC:-clang}
sdk=${HOST_SDK:-$(xcrun --show-sdk-path)}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/a2x-scanf.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/home"
"$cc" -isysroot "$sdk" -arch arm64 -O1 "$root/tests/native/scanf_float.c" -o "$tmp/scanf_float"
codesign -fs - --timestamp=none "$tmp/scanf_float"
printf '4.5\n' | HOME="$tmp/home" CFFIXED_USER_HOME="$tmp/home" TMPDIR="$tmp/" A2X_GUEST="$tmp/scanf_float" "$host"
