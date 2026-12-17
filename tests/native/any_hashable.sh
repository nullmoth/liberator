#!/bin/bash
# Run on an Intel Mac with a diagnostic a2xhost-mac. Pass the path to the
# host followed by one or more arm64/arm64e builds of any_hashable.swift.
#   swiftc -O -target arm64-apple-macosx27.2 tests/native/any_hashable.swift -o /tmp/hash-arm
#   bash tests/native/any_hashable.sh /path/to/a2xhost-mac /tmp/hash-arm
set -eu
host=$1
shift
test "$#" -gt 0
out=$(mktemp -d)
trap 'rm -f "$out/trace"; rmdir "$out"' EXIT
export SWIFT_DETERMINISTIC_HASHING=1 ARM2X86_HOST_TRACE=1 ARM2X86_TRACE_TRAMP=1
unset A2X_CELLS_OFF
for guest in "$@"; do
    for rounds in 160 640; do
        expected="rounds $rounds hits $((rounds * 2)) items 50"
        result=$(ROUNDS=$rounds "$host" "$guest" 2>"$out/trace")
        test "$result" = "$expected"
        grep -q 'relative Swift hash/equality witnesses' "$out/trace"
        if file "$guest" | grep -q arm64e; then
            grep -q 'Swift value witnesses' "$out/trace"
        fi
        faults=$(grep -c 'native -> guest' "$out/trace" || true)
        echo "$guest $result faults $faults"
        if [[ $rounds == 160 ]]; then
            warm=$faults
        elif (( faults > warm + 8 )); then
            echo "Fault count grew with repeated dictionary operations" >&2
            exit 1
        fi
    done
    result=$(ROUNDS=160 A2X_CELLS_OFF=1 "$host" "$guest" 2>"$out/trace")
    test "$result" = "rounds 160 hits 320 items 50"
    test "$(grep -c 'native -> guest' "$out/trace")" -gt "$warm"
done
