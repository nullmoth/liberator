#!/bin/bash
# Replay the before and after records without talking to LaunchServices.
set -eu -o pipefail
# shellcheck source=mac/tools/system-settings.sh
source "$(dirname "$0")/system-settings.sh"

stale='---
path: /System/Applications/System Settings.app (0x10)
identifier: com.apple.systempreferences
slices: arm64e arm64e.x1 (0000000000020100)
item flags: package application unsupported-format (0x0)
claimed schemes: settings-navigation:, x-apple.systempreferences:'
healthy=${stale/unsupported-format/native-app}
healthy=${healthy/arm64e arm64e.x1 (0000000000020100)/x86_64 arm64e arm64e.x1 (0000000000020108)}

dump_bundles() {
    if ((calls)); then
        printf '%s\n' "$after"
        return "$verify_status"
    fi
    printf '%s\n' "$record"
    return "$read_status"
}

host=register_one
register_one() {
    calls=$((calls + 1))
    [[ $# == 4 && $1 == "$registrar" && $2 == -f && $3 == -v && $4 == '/System/Applications/System Settings.app' ]] || exit 1
    return "$write_status"
}

check() {
    local name=$1 record=$2 expected=$3 expected_calls=$4 status=0 calls=0
    shift 4
    check_settings "$@" >/dev/null 2>&1 || status=$?
    if [[ $status != "$expected" || $calls != "$expected_calls" ]]; then
        echo "$name: exit $status, refreshes $calls (expected $expected, $expected_calls)" >&2
        exit 1
    fi
}

main_tests() {
    local after=$healthy read_status=0 write_status=0 verify_status=0
    check preview "$stale" 1 0
    check refresh "$stale" 0 1 --apply
    check healthy "$healthy" 0 0 --apply
    check missing "" 2 0 --apply
    check duplicate "$stale"$'\n'"$healthy" 2 0 --apply
    check other-app "${stale/com.apple.systempreferences/com.example.other}" 2 0 --apply
    check other-scheme "${stale/x-apple.systempreferences:/other:}" 2 0 --apply
    check other-mask "${stale/20100/20101}" 2 0 --apply
    check inconsistent "${stale/unsupported-format/native-app}" 2 0 --apply
    read_status=1 check partial-read "$stale" 2 0 --apply
    write_status=1 check failed-refresh "$stale" 1 1 --apply
    verify_status=1 check partial-verification "$stale" 1 1 --apply
    after=$stale check still-stale "$stale" 1 1 --apply
    echo "System Settings registration checks passed."
}

main_tests
