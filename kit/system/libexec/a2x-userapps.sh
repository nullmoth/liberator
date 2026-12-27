#!/bin/bash
# Gives the main program of every ARM-only application the user installs the interpreter as its Intel half,
# so it starts when opened. Run by its launch job as root; --undo puts every program back.
#
# Root never writes inside a folder another account owns. An app is routed with the rights of the account that owns
# it: root routes the apps it owns itself, and hands every other account's apps to that account, one pass per account
# (sudo -u, with everything the pass needs on its command line). In a folder an account owns (~/Applications) root
# acts on nothing at all, and there only that account's own apps are routed. Every pass refuses an app where any part
# from the .app down to the program is a link or is not owned by the app's owner, and a CFBundleExecutable that is not
# a plain file name; root's own pass also refuses a part that group or others may write, and replaces a file from
# inside its folder after checking that the folder is the one it checked. Root reads no file through an account's
# folder either: an account's originals are kept by that account, in a folder of its own under KEEP's parent.
# WAS: root walked /Users/*/Applications and wrote the routed program through Contents/MacOS as root, so an account
# could point Contents/MacOS at a root folder (this script's own) between the check and the write, and have root
# replace a file there; --undo wrote the same way, and CFBundleExecutable could hold "../".
set -u
umask 022
PATH=${A2X_PATH:-/usr/bin:/bin:/usr/sbin:/sbin}; export PATH
A=${A2X_DIR:-/usr/libexec/a2x}; KEEP=${A2X_KEEP:-/Library/NullMoth/a2x-userapps/orig}; LOG=${A2X_LOG:-/var/log/a2x-userapps.log}
UKEEP=${A2X_UKEEP:-/Library/NullMoth/a2x-userapps/users}   # <uid>/orig: one account's originals, owned by that account
ROOTS=${A2X_APP_ROOTS:-"/Applications /Applications/Utilities /Users/*/Applications"}
ME=${A2X_ME_UID:-$(id -u)}      # the account this pass acts for; root for the launch job (a test stands in for root)
ASUSER=${A2X_ASUSER:-}          # runs "$@" as account $1; empty = sudo (a test gives a stand-in)
SELF=$(cd "$(dirname "$0")" && pwd -P)/$(basename "$0")
CHILD=""                        # set in an account's pass: its lines go to root, which logs them
log() { if [ -n "$CHILD" ]; then echo "$*"; else echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG"; fi; }
as_user() { local u=$1; shift; if [ -n "$ASUSER" ]; then "$ASUSER" "$u" "$@"; else /usr/bin/sudo -n -u "#$u" -- "$@"; fi; }
wmode_ok() { local m; m=$(stat -f '%Lp' "$1" 2>/dev/null) || return 1; [ $(( 8#$m & 022 )) = 0 ]; }

# chain_ok <app> <path> <owner> [strict]: the .app and every folder and file below it down to <path> exist, are not
# links and belong to <owner>; strict also refuses one that group or others may write. A ".." or "." part is refused.
chain_ok() { local app=$1 p=$2 own=$3 strict=${4:-} rel cur part
  case "$p" in "$app") rel="";; "$app"/*) rel=${p#"$app"/};; *) return 1;; esac
  cur=$app
  while :; do
    [ ! -L "$cur" ] && [ -e "$cur" ] || return 1
    [ "$(stat -f '%u' "$cur" 2>/dev/null)" = "$own" ] || return 1
    [ -z "$strict" ] || wmode_ok "$cur" || return 1
    [ -n "$rel" ] || return 0
    part=${rel%%/*}; case "$part" in ''|.|..) return 1;; esac
    cur=$cur/$part
    case "$rel" in */*) rel=${rel#*/};; *) rel="";; esac
  done
}
# exe_of <app> <owner> [strict]: the app's CFBundleExecutable, read only when Contents/Info.plist passes chain_ok, and
# only when it is a plain file name (no "/", not starting with ".."), and only when Contents/MacOS resolves to the
# app's own Contents/MacOS (the program then cannot be anywhere else).
exe_of() { local x
  chain_ok "$1" "$1/Contents/Info.plist" "$2" "${3:-}" || return 1
  x=$(/usr/libexec/PlistBuddy -c "Print :CFBundleExecutable" "$1/Contents/Info.plist" 2>/dev/null </dev/null) || return 1
  case "$x" in ''|.|..*|*/*) return 1;; esac
  [ "$(cd -P "$1/Contents/MacOS" 2>/dev/null && pwd -P)" = "$(cd -P "$1" 2>/dev/null && pwd -P)/Contents/MacOS" ] || return 1
  printf '%s' "$x"
}
# put_in <app> <file> <src> <owner> [strict]: replaces <file> with <src>, keeping its mode (and, when root, its owner
# and group). Done from inside the file's folder, entered with cd -P, after checking that the folder reached is the
# one chain_ok checked (no link was swapped in on the way) and that <file> there is still a plain file of <owner>.
put_in() { ( app=$1 f=$2 src=$3 own=$4 strict=${5:-}
  chain_ok "$app" "$f" "$own" "$strict" && [ -f "$f" ] || exit 1
  want=$(cd -P "$(dirname "$app")" 2>/dev/null && pwd -P)/$(basename "$app")
  d=$(dirname "$f"); want=$want${d#"$app"}; n=$(basename "$f")
  cd -P "$d" 2>/dev/null && [ "$(pwd -P)" = "$want" ] || exit 1
  [ "$(stat -f '%u' .)" = "$own" ] && { [ -z "$strict" ] || wmode_ok .; } || exit 1
  [ -f "$n" ] && [ ! -L "$n" ] && [ "$(stat -f '%u' "$n")" = "$own" ] || exit 1
  perm=$(stat -f '%Lp' "$n"); og=$(stat -f '%u:%g' "$n")
  tn=$(mktemp "./.$n.a2xnew.XXXXXX") || exit 1             # a new name in the checked folder, never a fixed one
  cp "$src" "$tn" && { [ "$own" != 0 ] || chown -h "$og" "$tn"; } && chmod -h "$perm" "$tn" && mv -f "$tn" "$n" \
    || { rm -f "$tn"; exit 1; } ); }

made=0; cur=0; failed=0
# one <app> <program> <owner> <keep folder> [strict]: routes one program of an app this pass may act on.
one() { local app=$1 f=$2 own=$3 keep=$4 strict=${5:-} host ident id new old b tmp
  chain_ok "$app" "$f" "$own" "$strict" && [ -f "$f" ] || { log "REFUSED $f (a link, or not all of it is its owner's)"; return 0; }
  /usr/bin/file "$f" 2>/dev/null | /usr/bin/grep -q 'arm64' || return 0
  case "$("$A/a2xroute" --platform "$f" 2>/dev/null)" in
    6) host="$A/a2xhost-cat.unsigned"; ident=.a2xhost-cat;;
    1) host="$A/a2xhost-mac.unsigned"; ident=.a2xhost-mac;;
    *) return 0;;
  esac
  id=$(/usr/bin/codesign -dv -a x86_64 "$f" 2>&1 | sed -n 's/^Identifier=//p')
  if [ -n "$id" ] && [ "$id" != .a2xhost-mac ] && [ "$id" != .a2xhost-cat ]; then return 0; fi
  /usr/bin/file "$f" | /usr/bin/grep -q 'x86_64' && [ -z "$id" ] && return 0      # an unsigned Intel half: not ours either
  tmp=$(mktemp /tmp/a2xua.XXXXXX) || return 0
  MKROUTE_USER_APP=1 /bin/bash "$A/mkroute.sh" "$host" "$f" "$tmp" "$ident" >/dev/null 2>&1 || { failed=$((failed+1)); log "FAILED $f"; rm -f "$tmp"; return 0; }
  if [ -n "$id" ]; then
    old=$(/usr/bin/codesign -dvvv -a x86_64 "$f" 2>&1 | sed -n 's/^CDHash=//p'); new=$(/usr/bin/codesign -dvvv -a x86_64 "$tmp" 2>&1 | sed -n 's/^CDHash=//p')
    [ -n "$old" ] && [ "$old" = "$new" ] && { cur=$((cur+1)); rm -f "$tmp"; return 0; }
  else
    b="$keep$f"; [ -f "$b" ] || { mkdir -p "$(dirname "$b")" && cp -p "$f" "$b"; } || { failed=$((failed+1)); log "FAILED to keep $f"; rm -f "$tmp"; return 0; }
  fi
  if put_in "$app" "$f" "$tmp" "$own" "$strict"; then made=$((made+1)); log "routed $f"
  else failed=$((failed+1)); log "FAILED to replace $f (refused: a link or another owner on its path)"; fi
  rm -f "$tmp"
}
# A native Intel slice belongs to the app unless it is one of our routed hosts.
native_half() { local id
  /usr/bin/file -b "$1" 2>/dev/null | /usr/bin/grep -q 'x86_64' || return 1
  id=$(/usr/bin/codesign -dv -a x86_64 "$1" 2>&1 | sed -n 's/^Identifier=//p')
  case "$id" in .a2xhost-mac|.a2xhost-cat) return 1;; esac
  return 0; }
# A native nested bundle also seals its own children. Keep those children intact.
native_parent() { local outer=$1 child=$2 own=$3 strict=$4 p=${2%/*} x
  while [ "$p" != "$outer" ] && [ -n "$p" ]; do
    case "$p" in
      *.app)
        chain_ok "$outer" "$p" "$own" "$strict" || return 0
        x=$(exe_of "$p" "$own" "$strict") &&
          chain_ok "$outer" "$p/Contents/MacOS/$x" "$own" "$strict" &&
          [ -f "$p/Contents/MacOS/$x" ] &&
          native_half "$p/Contents/MacOS/$x" && return 0 ;;
    esac
    p=${p%/*}
  done
  return 1; }
# app <app> <owner> <keep folder> [strict]: the app's main program and those of the apps inside it (at most 64).
app() { local a=$1 own=$2 keep=$3 strict=${4:-} x n=0 h
  chain_ok "$a" "$a" "$own" "$strict" || return 0
  # Changing any nested helper would invalidate the native bundle's signature.
  if x=$(exe_of "$a" "$own" "$strict") && [ -f "$a/Contents/MacOS/$x" ]; then
    chain_ok "$a" "$a/Contents/MacOS/$x" "$own" "$strict" || return 0
    native_half "$a/Contents/MacOS/$x" && return 0
    one "$a" "$a/Contents/MacOS/$x" "$own" "$keep" "$strict"
  fi
  while IFS= read -r h; do n=$((n+1)); [ $n -gt 64 ] && break
    chain_ok "$a" "$h" "$own" "$strict" || continue
    native_parent "$a" "$h" "$own" "$strict" && continue
    x=$(exe_of "$h" "$own" "$strict") && [ -f "$h/Contents/MacOS/$x" ] && one "$a" "$h/Contents/MacOS/$x" "$own" "$keep" "$strict" </dev/null
  done < <(find "$a/Contents" -maxdepth 4 -name '*.app' -type d 2>/dev/null)
}
# app_of <file>: the outermost .app a kept file belongs to ("" when there is none)
app_of() { case "$1" in *.app/*) printf '%s.app' "${1%%.app/*}";; esac; }
# restore <file> <kept copy> <owner> [strict]: puts one kept original back, on the same checks as a route
restore() { local a; a=$(app_of "$1"); [ -n "$a" ] || return 1; put_in "$a" "$1" "$2" "$3" "${4:-}"; }

# ---- an account's own pass (run by root through as_user; everything it needs is on its command line) ----
case "${1:-}" in
  --as-owner|--owner-undo|--owner-put)
    CHILD=1; mode=$1; ME=${2:?}; A=${3:?}; K=${4:?}; shift 4
    [ "$(id -u)" = "$ME" ] || { echo "STOP this pass is for account $ME, not $(id -u)"; exit 1; }
    case "$mode" in
      --as-owner)
        for a in "$@"; do [ -d "$a" ] && [ ! -L "$a" ] && app "$a" "$ME" "$K"; done
        echo "pass: $made routed, $cur already current, $failed failed";;
      --owner-undo)       # this account's own kept originals
        n=0; if [ -d "$K" ] && [ ! -L "$K" ]; then
          while IFS= read -r b; do f=${b#"$K"}; restore "$f" "$b" "$ME" && n=$((n+1)) && echo "put back $f"; done < <(find "$K" -type f)
          rm -rf "$K"; fi
        echo "$n programs put back";;
      --owner-put)        # one original root kept from an older pass, given on stdin
        t=$(mktemp /tmp/a2xua-put.XXXXXX) || exit 1
        cat > "$t" && restore "${1:?}" "$t" "$ME" && echo "put back $1"; rc=$?; rm -f "$t"; exit $rc;;
    esac
    exit 0;;
esac

[ -f "$LOG" ] && [ ! -L "$LOG" ] && [ "$(stat -f %z "$LOG")" -gt 524288 ] && { tail -c 131072 "$LOG" > "$LOG.tmp" && mv -f "$LOG.tmp" "$LOG"; }
# account_pass <uid> <args...>: one account's pass; its lines are logged under its uid
account_pass() { local u=$1; shift; as_user "$u" /bin/bash "$SELF" "$@" | while IFS= read -r l; do log "account $u: $l"; done; }
# ukeep <uid>: that account's originals folder, made by root and handed to the account (root never writes in it)
ukeep() { local d="$UKEEP/$1"
  [ -d "$UKEEP" ] && [ ! -L "$UKEEP" ] || { mkdir -p "$UKEEP" && chmod 755 "$UKEEP"; } || return 1
  [ -d "$d" ] && [ ! -L "$d" ] && [ "$(stat -f %u "$d")" = "$1" ] && return 0
  [ ! -e "$d" ] && [ ! -L "$d" ] && mkdir "$d" && chown "$1" "$d" && chmod 700 "$d"; }

if [ "${1:-}" = "--undo" ]; then
  n=0
  # Root's own kept originals. One whose app root owns is put back here; one whose app an account owns (kept by an
  # older version of this script) is handed to that account on stdin and put back by it.
  if [ -d "$KEEP" ]; then
    while IFS= read -r b; do f=${b#"$KEEP"}; a=$(app_of "$f"); [ -n "$a" ] && [ -d "$a" ] && [ ! -L "$a" ] || continue
      o=$(stat -f %u "$a"); po=$(stat -f %u "$(dirname "$a")")
      if [ "$o" = "$ME" ] && [ "$po" = "$ME" ]; then restore "$f" "$b" "$ME" strict && n=$((n+1)) && log "put back $f"
      elif [ "$o" != "$ME" ]; then account_pass "$o" --owner-put "$o" "$A" "$UKEEP/$o/orig" "$f" < "$b"
      else log "left routed: $f (root's app in an account's folder; root acts in no account's folder)"; fi
    done < <(find "$KEEP" -type f)
    rm -rf "$KEEP"
  fi
  for d in "$UKEEP"/*; do u=${d##*/}; case "$u" in ''|*[!0-9]*) continue;; esac
    [ -d "$d" ] && [ ! -L "$d" ] && [ "$(stat -f %u "$d")" = "$u" ] || continue
    account_pass "$u" --owner-undo "$u" "$A" "$d/orig"
    rmdir "$d" 2>/dev/null
  done
  echo "$n programs put back by root; accounts put back their own (see $LOG)"; exit 0
fi

for t in "$A/a2xhost-mac.unsigned" "$A/a2xhost-cat.unsigned" "$A/mkroute.sh" "$A/a2xroute"; do [ -e "$t" ] || { log "STOP $t is missing"; exit 1; }; done
L=$(mktemp -d /tmp/a2xua-owners.XXXXXX) || exit 1; trap 'rm -rf "$L"' EXIT
for r in $ROOTS; do
  [ -d "$r" ] && [ ! -L "$r" ] || continue
  ro=$(stat -f %u "$r")
  for a in "$r"/*.app; do
    [ -d "$a" ] && [ ! -L "$a" ] || continue
    ao=$(stat -f %u "$a")
    if [ "$ro" != "$ME" ]; then [ "$ao" = "$ro" ] || continue; fi      # in an account's folder: that account's apps only
    if [ "$ao" = "$ME" ]; then app "$a" "$ME" "$KEEP" strict
    else printf '%s\n' "$a" >> "$L/$ao"; fi
  done
done
for l in "$L"/*; do [ -f "$l" ] || continue; u=${l##*/}; case "$u" in ''|*[!0-9]*) continue;; esac
  ukeep "$u" || { log "FAILED to make the originals folder of account $u; its apps were left alone"; continue; }
  apps=(); while IFS= read -r a; do apps+=("$a"); done < "$l"
  account_pass "$u" --as-owner "$u" "$A" "$UKEEP/$u/orig" "${apps[@]}"
done
[ $((made + failed)) = 0 ] || log "pass: $made routed, $cur already current, $failed failed"
exit 0
