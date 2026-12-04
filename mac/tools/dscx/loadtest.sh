#!/bin/bash
# loadtest.sh <rebuilt file>... : relabel a copy x86_64h -> x86_64 (Rosetta runs no x86_64h), ad-hoc sign, dlopen it,
# then list every ObjC class the image registered with its method count (realizing each class runs the runtime's
# own fix-ups of selectors, method lists and protocols over the rebuilt data)
D=$(cd "$(dirname "$0")" && pwd); mkdir -p "$D/lt"
for f in "$@"; do
  b=$(basename "$f"); cp "$f" "$D/lt/$b"
  python3 "$D/dscfix.py" --test "$D/lt/$b" >/dev/null && codesign -f -s - "$D/lt/$b" 2>/dev/null
  perl -e 'alarm 60; exec @ARGV' arch -x86_64 "$D/objtest" "$D/lt/$b" > "$D/lt/$b.out" 2>&1; rc=$?
  echo "== $b rc=$rc"; head -c 1500 "$D/lt/$b.out"; echo
done
