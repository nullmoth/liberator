#!/bin/bash
# Installs the macOS 27 system package: the interpreter for Apple silicon programs and the start-up scripts.
# Apple's programs stay Apple's; the kernel's exec hook sends them to the interpreter. Dry run unless --apply is given; --uninstall puts everything back.
# usage: install-system.sh [--system <volume> --data <volume>] [--dry-run | --apply | --uninstall]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
MODE=dry; SYS=""; DATA=""
while [ $# -gt 0 ]; do
  case "$1" in
    --apply|--uninstall) MODE=$1;;
    --dry-run|dry) MODE=dry;;
    --system) SYS=${2:-}; shift;;
    --data) DATA=${2:-}; shift;;
    --payload|--esp) shift;;                 # given by Golden Gate to every installer it runs; not used here
    *) echo "STOP: usage: install-system.sh [--system <volume> --data <volume>] [--dry-run | --apply | --uninstall]"; exit 1;;
  esac
  shift
done
SYS=${SYS%/}; DATA=${DATA%/}
if [ -n "$SYS" ] || [ -n "$DATA" ]; then
  [ -n "$SYS" ] && [ -n "$DATA" ] || { echo "STOP: --system and --data are given together"; exit 1; }
  [ -f "$SYS/System/Library/CoreServices/SystemVersion.plist" ] || { echo "STOP: $SYS is not a macOS system volume"; exit 1; }
  [ -d "$DATA/Library" ] || { echo "STOP: $DATA is not a macOS data volume"; exit 1; }
fi
# >>> common.sh ownpath
r() { case "$1" in /Library|/usr/local|/private/var|/Users|/Library/*|/usr/local/*|/private/var/*|/Users/*) printf '%s' "$DATA$1";; *) printf '%s' "$SYS$1";; esac; }
# <<< common.sh ownpath
STATE=$(r /Library/NullMoth/golden-gate)
ORIG=$STATE/orig
LOG=$STATE/install.log
PB=/usr/libexec/PlistBuddy
say() { echo "$*"; [ -d "$STATE" ] && echo "$(date '+%F %T') $*" >> "$LOG"; }
# >>> common.sh kitdie
die() { say "STOP: $*"; exit 1; }
# <<< common.sh kitdie
# >>> common.sh work
# mk_work: one private working folder per run (mode 0700) under /private/var/tmp, removed on exit, interrupt or
# termination. Sets NM_WORK and returns; call it once. Callers use sub-paths of $NM_WORK instead of their own mktemp.
# A script with its own cleanup() calls nm_cleanup_work from it.
mk_work() {
  [ -n "${NM_WORK:-}" ] && return 0
  NM_WORK=$(mktemp -d /private/var/tmp/nullmoth.XXXXXX 2>/dev/null || mktemp -d /tmp/nullmoth.XXXXXX) || return 1   # /tmp where the first is missing (Recovery)
  chmod 700 "$NM_WORK"
  trap nm_cleanup_work EXIT
  trap 'nm_cleanup_work; exit 130' INT
  trap 'nm_cleanup_work; exit 143' TERM
}
nm_cleanup_work() { [ -n "${NM_WORK:-}" ] && [ -d "$NM_WORK" ] && rm -rf "$NM_WORK"; NM_WORK=; return 0; }
# <<< common.sh work
# every temporary file of this run lives in one private folder that is removed on exit, including a stop
mk_work || { echo "STOP: could not make a private working folder"; exit 1; }
run() { if [ "$MODE" = "--apply" ]; then "$@"; else echo "  would run: $*"; fi; }
# A file this install replaces is kept, never deleted: when what is in place differs from what is placed, the copy in
# place goes to a dated folder under /Library/NullMoth/backups first (the originals above are the files from before the
# first install, for uninstall; these are the ones each later install replaced). The folder is named at the end.
RUNBK=$(r /Library/NullMoth/backups)/system-$(date +%Y%m%d-%H%M%S); RUNBK_USED=0
backup_current() { local dst=$1 src=$2 rel; [ -f "$dst" ] && [ ! -L "$dst" ] || return 0; cmp -s "$dst" "$src" && return 0
  # The data volume of a system that is not running is named "<system volume> - Data": taking the system volume's name
  # off first left " - Data/..." and the copy went to a folder beside the dated one, which then failed the install.
  case "$dst" in "$DATA"/*) rel=${dst#"$DATA"};; *) rel=${dst#"$SYS"};; esac; mkdir -p "$RUNBK$(dirname "$rel")" && chmod 700 "$(dirname "$RUNBK")" "$RUNBK" \
    && cp -p "$dst" "$RUNBK$rel" && RUNBK_USED=1; }   # root-only folder: replaced programs keep their set-id bits
# MEASURED on macOS 27.2: neither `cp -X` nor `ditto --noextattr --norsrc` drops com.apple.quarantine - the copy
# carries it (macOS applies it to the destination; only com.apple.provenance is left when it is removed). launchd
# refuses a job file that has it with error 155, and a kit unpacked from a downloaded archive has it on everything: a
# laptop reported every one of the kit's jobs refused that way, so the collection loader never ran and macOS 27 started
# with no driver at all. Removing the attribute is the only thing that works; do not "simplify" this back to cp -X.
unquarantine() { /usr/bin/xattr -d com.apple.quarantine "$1" 2>/dev/null; return 0; }
place() { local mode=$1 src=$2 dst=$3
  if [ "$MODE" != "--apply" ]; then echo "  would place: $dst"; return 0; fi
  backup_current "$dst" "$src" || die "could not keep a copy of $dst before replacing it"
  cp -X "$src" "$dst.ggnew" && chown root:wheel "$dst.ggnew" && chmod "$mode" "$dst.ggnew" \
    && unquarantine "$dst.ggnew" && mv -f "$dst.ggnew" "$dst" || { rm -f "$dst.ggnew"; die "could not place $dst"; }; }
add() { local mode=$1 src=$2 lf=$3 d p todo="" x left
  d=$(r "$lf")
  [ -f "$src" ] || die "kit has no ${src#"$HERE"/}"
  if [ -f "$d" ] && [ ! -L "$d" ] && [ "$(md5 -q "$d")" = "$(md5 -q "$src")" ] && [ "$(stat -f '%u:%g %Lp' "$d")" = "0:0 $mode" ]; then
    echo "  already in place: $lf"; return 0
  fi
  if [ "$MODE" != "--apply" ]; then echo "  would place: $d"; return 0; fi
  p=${lf%/*}
  while [ -n "$p" ] && [ ! -d "$(r "$p")" ]; do todo="$p
$todo"; p=${p%/*}; done
  while IFS= read -r x; do [ -n "$x" ] || continue
    mkdir "$(r "$x")" && chown root:wheel "$(r "$x")" && chmod 755 "$(r "$x")" && echo "$x" >> "$STATE/added-dirs.list" || die "could not make the folder $x"
  done <<EOF
$todo
EOF
  if [ -e "$d" ] || [ -L "$d" ]; then
    if [ ! -e "$ORIG$lf" ]; then mkdir -p "$(dirname "$ORIG$lf")" && cp -p "$d" "$ORIG$lf" || die "could not keep the original of $lf"; fi
  elif ! grep -Fxq -- "$lf" "$STATE/added.list" 2>/dev/null; then echo "$lf" >> "$STATE/added.list"; fi
  backup_current "$d" "$src" || die "could not keep a copy of $lf before replacing it"
  rm -f "$d.ggnew"
  cp -X "$src" "$d.ggnew" && chown root:wheel "$d.ggnew" && chmod "$mode" "$d.ggnew" && mv -f "$d.ggnew" "$d" || { rm -f "$d.ggnew"; die "could not place $lf"; }
  /usr/bin/xattr -c "$d" 2>/dev/null
  [ "$(md5 -q "$d")" = "$(md5 -q "$src")" ] || die "$lf does not read back as the kit's file"
  [ "$(stat -f '%u:%g %Lp' "$d")" = "0:0 $mode" ] || die "$lf reads back with owner $(stat -f '%u:%g' "$d") and mode $(stat -f '%Lp' "$d"), not root:wheel $mode; does the volume ignore ownership?"
  left=$(/usr/bin/xattr "$d" 2>/dev/null | tr '\n' ' ')
  say "placed $lf$([ -z "$left" ] || echo " (it still carries: $left)")"
}

[ "$(id -u)" = 0 ] || die "run with sudo"
if [ "$(stat -f %z "$LOG" 2>/dev/null || echo 0)" -gt 1048576 ]; then tail -c 524288 "$LOG" > "$LOG.cap" 2>/dev/null && mv -f "$LOG.cap" "$LOG"; fi
[ "$(/usr/sbin/sysctl -n hw.cputype 2>/dev/null)" = 7 ] || die "this installs on an Intel machine"
if [ -n "$SYS" ]; then BUILD=$(/usr/bin/plutil -extract ProductBuildVersion raw -o - "$SYS/System/Library/CoreServices/SystemVersion.plist" 2>/dev/null)
else BUILD=$(sw_vers -buildVersion); fi
KITBUILD=$(sed -n 's/^BuildVersion:[[:space:]]*//p' "$HERE/BUILT-ON.txt")
[ -n "$KITBUILD" ] || die "the kit has no BUILT-ON.txt"
[ "$BUILD" = "$KITBUILD" ] || die "this kit is for macOS build $KITBUILD and ${SYS:-this machine} has ${BUILD:-no readable build}; the route list would not match"

if [ "$MODE" = "--uninstall" ]; then
  [ -d "$ORIG" ] || die "nothing to uninstall: $ORIG does not exist"
  # The gates this removes are named by the window server's and the login window's own job files, which are put back
  # here. A put-back that fails on a read-only system volume, followed by the removal, leaves those jobs naming files
  # that are gone, and the next start has no desktop: so the volume is made writable first, every put-back is counted,
  # and nothing is removed after one failed.
  UNMNT=${SYS:-/}
  if mount | grep -F " on $UNMNT (" | grep -q 'read-only'; then
    /sbin/mount -uw "$UNMNT" 2>/dev/null
    mount | grep -F " on $UNMNT (" | grep -q 'read-only' && die "the system volume is read-only and could not be made writable: nothing was put back or removed"
  fi
  n=0; nfail=0
  while IFS= read -r b; do
    f=$(r "${b#"$ORIG"}")
    if cp -p "$b" "$f.ggrestore" && mv -f "$f.ggrestore" "$f"; then n=$((n+1)); else rm -f "$f.ggrestore"; nfail=$((nfail+1)); echo "  could not put back $f" >&2; fi
  done < <(find "$ORIG" -type f)
  [ "$nfail" = 0 ] || die "$nfail of Apple's own files could not be put back: nothing was removed, and the kept originals are still in $ORIG"
  # Programs routed for ARM apps are put back by the script that routed them, while it and its tools are still here.
  # On a volume that is not the running system there is no account to act in: the routed programs stay as they are.
  UA=$(r /Library/NullMoth/libexec/a2x-userapps.sh)
  if [ -z "$SYS" ] && [ -f "$UA" ]; then
    /bin/bash "$UA" --undo || echo "  NOTE: not every routed program could be put back (see /var/log/a2x-userapps.log)" >&2
  fi
  for f in /Library/LaunchDaemons/com.nullmoth.a2xarm.plist /Library/LaunchDaemons/com.nullmoth.a2xuserapps.plist /Library/LaunchDaemons/com.nullmoth.bringup.auxload.plist \
           /Library/LaunchDaemons/com.nullmoth.keepdisplayawake.boot.plist /Library/LaunchDaemons/com.nullmoth.startreport.plist /Library/LaunchDaemons/com.nullmoth.spotlightown.plist; do
    [ -f "$(r "$f")" ] && { [ -z "$SYS" ] && /bin/launchctl bootout system "$f" 2>/dev/null; rm -f "$(r "$f")"; }
  done
  rm -rf "$(r /Library/NullMoth/cacheset)" "$(r /Library/NullMoth/cacheset.stamp)"
  rm -rf "$(r /usr/libexec/a2x)" "$(r /Library/NullMoth/bringup)" "$(r /usr/local/libexec/a2x-keepalive.sh)" "$(r /usr/local/libexec/a2x-userapps.sh)" "$(r /usr/local/lib/arm2x86)"
  rm -rf "$(r /Library/NullMoth/libexec)" "$(r /Library/NullMoth/lib/charging-init.dylib)" "$(r /usr/local/lib/nullmoth/charging-init.dylib)"
  if [ -f "$STATE/added.list" ]; then
    while IFS= read -r p; do [ -n "$p" ] || continue; [ -e "$ORIG$p" ] || rm -f "$(r "$p")"; done < "$STATE/added.list"
    rm -f "$STATE/added.list"
  fi
  if [ -f "$STATE/added-dirs.list" ]; then
    /usr/bin/tail -r "$STATE/added-dirs.list" | while IFS= read -r p; do [ -n "$p" ] && rmdir "$(r "$p")" 2>/dev/null; done
    rm -f "$STATE/added-dirs.list"
  fi
  say "restored $n programs and removed the interpreter; restart to finish"
  exit 0
fi

echo "== 1. the kit is intact"
bad=0
while read -r sum path; do
  [ -f "$HERE/$path" ] || { echo "  missing $path"; bad=$((bad+1)); continue; }
  [ "$(md5 -q "$HERE/$path")" = "$sum" ] || { echo "  changed $path"; bad=$((bad+1)); }
done < "$HERE/MD5SUMS"
[ "$bad" = 0 ] || die "$bad kit files are missing or changed"
for t in /usr/bin/codesign /usr/bin/plutil "$PB"; do [ -x "$t" ] || die "$t is missing on this system"; done
echo "  ok"

SYSMNT=${SYS:-/}
if mount | grep -F " on $SYSMNT (" | grep -q 'read-only'; then
  if [ "$MODE" = "--apply" ]; then /sbin/mount -uw "$SYSMNT" 2>/dev/null; mount | grep -F " on $SYSMNT (" | grep -q 'read-only' && die "the system volume is read-only and could not be made writable"; say "system volume remounted writable"
  else echo "  the system volume is read-only: --apply will remount it writable"; fi
fi
[ "$MODE" = "--apply" ] && { mkdir -p "$ORIG" || die "cannot create $STATE"; chmod 755 "$STATE"; chmod 700 "$ORIG"
  [ -d "$(dirname "$RUNBK")" ] && chmod 700 "$(dirname "$RUNBK")"; } # root only: a kept original keeps its set-id bit, and an old set-id copy must not stay runnable after Apple patches the one in place

echo "== 2. the interpreter in /usr/libexec/a2x"
SIGNED=$(mktemp "$NM_WORK/host.XXXXXX")
cp "$HERE/a2x/a2xhost-mac.unsigned" "$SIGNED" || die "copy"
/usr/bin/codesign -f -s - -i .a2xhost-mac --entitlements "$HERE/a2x/a2xhost-standalone.entitlements.plist" "$SIGNED" >/dev/null 2>&1 || die "could not sign the interpreter"
/usr/bin/codesign --verify --strict "$SIGNED" || die "the signed interpreter does not verify"
run mkdir -p "$(r /usr/libexec/a2x)"
# a2xresp: rebuilds a program's Quarantine responsibility from its adopted identity right after the host adopts it,
# so TCC sees the app, not the launcher (it carries com.apple.private.responsibility.set-arbitrary).
for f in a2xhost-cat a2xpre.dylib a2xresp; do place 755 "$HERE/a2x/$f" "$(r "/usr/libexec/a2x/$f")"; done
place 755 "$SIGNED" "$(r /usr/libexec/a2x/a2xhost-mac)"
# Only this exact service has been tested without the union entitlements.
# Sign the same interpreter from the kit. Never use the shared empty key.
install_dock_host() {
  local guest digest host dir
  guest=$(r /System/Library/CoreServices/Dock.app/Contents/XPCServices/DockHelper.xpc/Contents/MacOS/DockHelper)
  [ -f "$guest" ] || return 0
  digest=$(/usr/bin/shasum -a 256 "$guest" 2>/dev/null | awk '{print $1}') || return 0
  [ "$digest" = 0019044ee7fe41e21fca7971355fe15e6601a30e1c98e66670eff89fcba5242c ] || return 0
  for dir in /usr/libexec/a2x/hosts /usr/libexec/a2x/hosts/DockHelper-26B123; do
    [ ! -L "$(r "$dir")" ] || die "unexpected symbolic link at $dir"
  done
  host=$(mktemp "$NM_WORK/dock.XXXXXX") || die "cannot stage DockHelper host"
  cp "$HERE/a2x/a2xhost-mac.unsigned" "$host" || die "copy DockHelper host"
  /usr/bin/codesign -f -s - -i .a2xhost-mac "$host" || die "could not sign DockHelper host"
  /usr/bin/codesign --verify --strict "$host" || die "DockHelper host does not verify"
  add 755 "$host" /usr/libexec/a2x/hosts/DockHelper-26B123/a2xhost-mac
  rm -f "$host"
}
install_dock_host
# The exec hook starts /usr/libexec/a2x/a2xhost for every Apple silicon program. It is the interpreter itself: it runs
# xpcproxy without a second exec, so a service keeps the identity launchd gave it, and starts every other program
# through a2xhost-mac or a2xhost-cat.
place 755 "$SIGNED" "$(r /usr/libexec/a2x/a2xhost)"
# Every other program goes through the small launcher, which starts the right interpreter at once: a process the
# system manages (a widget extension) is suspended a few milliseconds after it starts unless it has moved on by then.
place 755 "$HERE/a2x/a2xlaunch" "$(r /usr/libexec/a2x/a2xlaunch)"
# The Apple board name Software Update reports for this machine. Liberator names it for the kind of machine
# (A2X_BOARD); without that the kit's own default, a Mac Studio's, is used.
BOARDSRC="$HERE/a2x/board"
case "${A2X_BOARD:-}" in
  "") ;;
  *[!A-Za-z0-9-]*) die "the board name '$A2X_BOARD' is not a board name";;
  *) BOARDSRC=$(mktemp "$NM_WORK/board.XXXXXX") && printf '%s' "$A2X_BOARD" > "$BOARDSRC" || die "could not write the board name";;
esac
if [ -f "$BOARDSRC" ]; then
  run mkdir -p "$(r /Library/NullMoth/a2x)"
  place 644 "$BOARDSRC" "$(r /Library/NullMoth/a2x/board)"
fi
[ "$BOARDSRC" = "$HERE/a2x/board" ] || rm -f "$BOARDSRC"
place 755 "$HERE/a2x/a2xroute" "$(r /usr/libexec/a2x/a2xroute)"
place 755 "$HERE/a2x/mkroute.sh" "$(r /usr/libexec/a2x/mkroute.sh)"
place 755 "$HERE/a2x/a2xhost-mac.unsigned" "$(r /usr/libexec/a2x/a2xhost-mac.unsigned)"
place 755 "$HERE/a2x/a2xhost-cat.unsigned" "$(r /usr/libexec/a2x/a2xhost-cat.unsigned)"
# the arm64 libc++ every hosted process maps: root-owned (it was in /usr/local/lib/arm2x86, which Homebrew gives the user)
run mkdir -p "$(r /Library/NullMoth/lib/arm2x86)"
run chown root:wheel "$(r /Library/NullMoth)" "$(r /Library/NullMoth/lib)" "$(r /Library/NullMoth/lib/arm2x86)"
run chmod 755 "$(r /Library/NullMoth)" "$(r /Library/NullMoth/lib)" "$(r /Library/NullMoth/lib/arm2x86)"
place 755 "$HERE/a2x/libc++.1.0.dylib" "$(r /Library/NullMoth/lib/arm2x86/libc++.1.0.dylib)"
run rm -rf "$(r /usr/local/lib/arm2x86)"

place 755 "$HERE/a2x/libcsfill.dylib" "$(r /usr/libexec/a2x/libcsfill.dylib)"
# Find My: the builder of arm64 library copies, its list, and the start-up step that runs it (a2x-keepalive.sh)
for f in guestset cacheset.sh; do place 755 "$HERE/a2x/$f" "$(r "/usr/libexec/a2x/$f")"; done
place 644 "$HERE/a2x/cacheset.list" "$(r /usr/libexec/a2x/cacheset.list)"
for cs_job in /System/Library/LaunchAgents/com.apple.corespotlightd.plist /System/Library/LaunchAgents/com.apple.managedcorespotlightd.plist; do
cs_f=$(r "$cs_job")
if [ ! -f "$cs_f" ]; then echo "  no $cs_job on this system; skipped"
elif [ "$("$PB" -c "Print :EnvironmentVariables:DYLD_INSERT_LIBRARIES" "$cs_f" 2>/dev/null)" = /usr/libexec/a2x/libcsfill.dylib ]; then echo "  already loads the library: $cs_job"
elif "$PB" -c "Print :EnvironmentVariables:DYLD_INSERT_LIBRARIES" "$cs_f" >/dev/null 2>&1; then die "$cs_job already inserts another library; not touched"
elif [ "$MODE" != "--apply" ]; then echo "  would edit: $cs_job"
else
  cs_t=$(mktemp "$NM_WORK/job.XXXXXX") && cp "$cs_f" "$cs_t" || die "copy of $cs_job"
  "$PB" -c "Print :EnvironmentVariables" "$cs_t" >/dev/null 2>&1 || "$PB" -c "Add :EnvironmentVariables dict" "$cs_t" >/dev/null || die "could not edit $cs_job"
  "$PB" -c "Add :EnvironmentVariables:DYLD_INSERT_LIBRARIES string /usr/libexec/a2x/libcsfill.dylib" "$cs_t" >/dev/null || die "could not edit $cs_job"
  /usr/bin/plutil -lint "$cs_t" >/dev/null || die "the edited $cs_job does not parse; not installed"
  cs_b="$ORIG$cs_job"; if [ ! -f "$cs_b" ]; then mkdir -p "$(dirname "$cs_b")" && cp -p "$cs_f" "$cs_b" || die "could not keep the original of $cs_job"; fi
  place 644 "$cs_t" "$cs_f"; rm -f "$cs_t"; say "edited $cs_job"
fi
done

echo "== 3. boot-time bring-up"
# The two root jobs' scripts and the library put into a root daemon live under /Library/NullMoth, never /usr/local:
# Intel Homebrew (and 1401's own "Set up Homebrew") gives /usr/local/lib and often /usr/local itself to the user, who
# could then rename a folder and put their own script or library at the path a root job runs or loads.
run mkdir -p "$(r /Library/NullMoth/bringup)" "$(r /Library/NullMoth/libexec)" "$(r /Library/LaunchDaemons)"
# Interpreter stop reports: any process adds one, nothing but root reads, replaces or deletes. Root-owned, sticky,
# write+search for everyone (1733) - never the world-writable 1777 an earlier build left behind.
# /var/tmp is writable by everyone: a link or a file someone else put at this name is refused, never followed.
RD="$(r /private/var/tmp/a2x-reports)"
[ -L "$RD" ] && die "a2x-reports is a link; remove $RD and run again"
[ -e "$RD" ] && [ ! -d "$RD" ] && die "a2x-reports is not a folder; remove $RD and run again"
[ -d "$RD" ] && [ "$(stat -f %u "$RD")" != 0 ] && die "a2x-reports is not owned by root; remove $RD and run again"
run mkdir -p "$RD"
run chown -h root:wheel "$RD"
run chmod -h 1733 "$RD"
if [ "$MODE" = "--apply" ]; then
  [ "$(stat -f '%u:%g %Sp' "$(r /private/var/tmp/a2x-reports)")" = "0:0 drwx-wx-wt" ] || die "a2x-reports is not root:wheel 1733"
  # Set the mode on an open descriptor, never by path: open without following links, then check the same
  # file (regular, one link) and fchmod it. A path check followed by chmod can be raced in a shared folder.
  /usr/bin/perl -e 'use Fcntl; for (@ARGV) { sysopen(my $f, $_, O_RDONLY|O_NOFOLLOW|O_NONBLOCK) or next; my @s = stat($f); chmod(0600, $f) if -f _ && $s[3] == 1; close $f }' "$(r /private/var/tmp/a2x-reports)"/*.log
fi
for f in nvload.sh ws-gate.sh lw-gate.sh cryptex-place.sh start-report.sh spotlight-own.sh nvgo wsready; do
  [ -f "$HERE/bringup/$f" ] || die "kit has no bringup/$f"
  place 755 "$HERE/bringup/$f" "$(r "/Library/NullMoth/bringup/$f")"
done
[ -f "$HERE/libexec/a2x-keepalive.sh" ] || die "kit has no libexec/a2x-keepalive.sh"
place 755 "$HERE/libexec/a2x-keepalive.sh" "$(r /Library/NullMoth/libexec/a2x-keepalive.sh)"
[ -f "$HERE/libexec/a2x-userapps.sh" ] || die "kit has no libexec/a2x-userapps.sh"
place 755 "$HERE/libexec/a2x-userapps.sh" "$(r /Library/NullMoth/libexec/a2x-userapps.sh)"
# copies an earlier kit ran from /usr/local are taken away (the jobs above name the new place)
run rm -f "$(r /usr/local/libexec/a2x-keepalive.sh)" "$(r /usr/local/libexec/a2x-userapps.sh)"
for p in com.nullmoth.a2xarm.plist com.nullmoth.a2xuserapps.plist com.nullmoth.bringup.auxload.plist com.nullmoth.keepdisplayawake.boot.plist com.nullmoth.startreport.plist com.nullmoth.spotlightown.plist; do
  [ -f "$HERE/daemons/$p" ] || die "kit has no $p"
  /usr/bin/plutil -lint "$HERE/daemons/$p" >/dev/null || die "$p does not parse"
  place 644 "$HERE/daemons/$p" "$(r "/Library/LaunchDaemons/$p")"
done
# The menu bar needs a regular app (Finder) to own it. At login a background UI server that may activate itself
# (AccessibilityUIServer) can become the front app before Finder checks in; nothing then owns the bar and the system
# slides it off screen. This agent waits for Finder and, only in that state, activates it. It logs to
# ~/Library/Logs/NullMoth/menubar-guard.log and exits.
run mkdir -p "$(r /Library/NullMoth/menubar)" "$(r /Library/LaunchAgents)"
[ -f "$HERE/menubar/NullMoth Menu Bar" ] || die "kit has no menubar/NullMoth Menu Bar"
place 755 "$HERE/menubar/NullMoth Menu Bar" "$(r "/Library/NullMoth/menubar/NullMoth Menu Bar")"
/usr/bin/plutil -lint "$HERE/agents/com.nullmoth.menubar-guard.plist" >/dev/null || die "com.nullmoth.menubar-guard.plist does not parse"
place 644 "$HERE/agents/com.nullmoth.menubar-guard.plist" "$(r /Library/LaunchAgents/com.nullmoth.menubar-guard.plist)"
# Generative search (hybridsearchd) needs Apple silicon: its framework stops with "Not supported on non-Apple silicon
# device" when its indexing task starts, and Intel Tahoe does not ship it at all. Apple's feature-flag override is not
# read on this build, so this agent turns the job off for each user at login with launchd's own per-service disable.
/usr/bin/plutil -lint "$HERE/agents/com.nullmoth.intel-unsupported.plist" >/dev/null || die "com.nullmoth.intel-unsupported.plist does not parse"
place 644 "$HERE/agents/com.nullmoth.intel-unsupported.plist" "$(r /Library/LaunchAgents/com.nullmoth.intel-unsupported.plist)"

echo "== 3b. Apple's own macOS updates are not downloaded or installed by themselves"
# The kernel collections and the system patches of this package are made for one build ($KITBUILD). A newer macOS 27 build
# installed over it would start without them, so Apple's update is checked for but never taken without the owner asking
# (see docs/UPDATES.md). Security data and configuration data updates stay on.
[ -f "$HERE/hold/com.apple.SoftwareUpdate.plist" ] || die "kit has no hold/com.apple.SoftwareUpdate.plist"
/usr/bin/plutil -lint "$HERE/hold/com.apple.SoftwareUpdate.plist" >/dev/null || die "hold/com.apple.SoftwareUpdate.plist does not parse"
add 644 "$HERE/hold/com.apple.SoftwareUpdate.plist" /Library/Preferences/com.apple.SoftwareUpdate.plist

echo "== 3a. two files macOS 27 needs on an Intel PC and does not have"
# The DriverKit cache is Apple's file and is not in this package. The app fetched it from Apple's macOS 27 restore image on this
# machine, applied driverkit/dsc-recipe.json and left the result in the folder NMX_APPLE_FETCHED names (the same setting the
# kext rows use).
# The laydown makes it from Apple's own file in the restore image (laydown/nmdsc); an install already running macOS 27 has it
# from then (or from an earlier kit, which carried the same bytes). Either way the file in place must be the recipe's.
DKFIN=$(/usr/bin/plutil -extract final_sha256 raw -o - "$HERE/driverkit/dsc-recipe.json") || die "the DriverKit recipe does not read"
DKT=$(r /System/DriverKit/System/Library/dyld/dyld_shared_cache_x86_64)
DSC=${NMX_APPLE_FETCHED:+${NMX_APPLE_FETCHED%/}/dyld_shared_cache_x86_64}
if [ -f "$DKT" ] && [ "$(/usr/bin/shasum -a 256 "$DKT" | awk '{print $1}')" = "$DKFIN" ]; then
  echo "  DriverKit cache: in place and the recipe's file; kept"
elif [ -n "$DSC" ] && [ -f "$DSC" ] && [ "$(/usr/bin/shasum -a 256 "$DSC" | awk '{print $1}')" = "$DKFIN" ]; then
  add 644 "$DSC" /System/DriverKit/System/Library/dyld/dyld_shared_cache_x86_64
else
  die "the DriverKit cache is missing: it is made from Apple's own file in the macOS 27 restore image when macOS 27 is laid down, and this system has none that matches the recipe"
fi
CHG="$HERE/lib/charging-init.dylib"
[ -f "$CHG" ] || die "kit has no lib/charging-init.dylib"
chgsum=$(/usr/bin/shasum -a 256 "$CHG" | awk '{print $1}')
[ ${#chgsum} = 64 ] || die "could not take the checksum of lib/charging-init.dylib"
[ "$(sed -n 's/^CHG_SHA=//p' "$HERE/libexec/a2x-keepalive.sh")" = "$chgsum" ] || die "libexec/a2x-keepalive.sh names another checksum than lib/charging-init.dylib has ($chgsum); the start-up script would not use it"
add 755 "$CHG" /Library/NullMoth/lib/charging-init.dylib
if [ "$MODE" = "--apply" ]; then
  # each folder from /Library down to the library: root-owned and writable by nobody else (it goes into a root daemon)
  d=$(r /Library/NullMoth/lib)
  chown root:wheel "$d" && chmod 755 "$d" || die "/Library/NullMoth/lib could not be made root:wheel 755"
  for x in /Library/NullMoth/lib /Library/NullMoth /Library; do d=$(r "$x")
    [ ! -L "$d" ] && [ "$(stat -f %u "$d")" = 0 ] && [ $(( 0$(stat -f %Lp "$d") & 022 )) -eq 0 ] || die "$x can be changed by someone other than root"
  done
  rm -f "$(r /usr/local/lib/nullmoth/charging-init.dylib)"
fi

echo "== 3b. the window server and the login window start through the gates"
gate_job() {  # <job path> <Apple's program> <gate script> <ws|lw>
  local lf=$1 apple=$2 gate=$3 kind=$4 f t cur b
  f=$(r "$lf"); [ -f "$f" ] || die "$lf is missing on this system"
  cur=$("$PB" -c "Print :ProgramArguments:0" "$f" 2>/dev/null)
  if [ "$cur" = "$gate" ]; then echo "  already through its gate: $lf"; return 0; fi
  [ "$cur" = "$apple" ] || die "$lf starts $cur, which is neither Apple's program nor the gate; not touched"
  if [ "$MODE" != "--apply" ]; then echo "  would edit: $lf"; return 0; fi
  t=$(mktemp "$NM_WORK/job.XXXXXX") && cp "$f" "$t" || die "copy of $lf"
  "$PB" -c "Set :ProgramArguments:0 $gate" "$t" >/dev/null || die "could not edit $lf"
  if [ "$kind" = ws ]; then
    for k in StandardErrorPath StandardOutPath; do
      "$PB" -c "Add :$k string /var/log/nullmoth-ws-stderr.log" "$t" >/dev/null 2>&1 || "$PB" -c "Set :$k /var/log/nullmoth-ws-stderr.log" "$t" >/dev/null || die "could not edit $lf"
    done
  else
    "$PB" -c "Set :Program $gate" "$t" >/dev/null || die "could not edit $lf"
  fi
  /usr/bin/plutil -lint "$t" >/dev/null || die "the edited $lf does not parse; not installed"
  [ "$("$PB" -c "Print :ProgramArguments:0" "$t")" = "$gate" ] || die "the edit of $lf did not take; not installed"
  b="$ORIG$lf"
  if [ ! -f "$b" ]; then mkdir -p "$(dirname "$b")" && cp -p "$f" "$b" || die "could not keep the original of $lf"; fi
  place 644 "$t" "$f"; rm -f "$t"
  say "edited $lf"
}
gate_job /System/Library/LaunchDaemons/com.apple.WindowServer.plist /System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer /Library/NullMoth/bringup/ws-gate.sh ws
gate_job /System/Library/LaunchDaemons/com.apple.loginwindow.plist /System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow /Library/NullMoth/bringup/lw-gate.sh lw

echo "== 3c. Wi-Fi joins do not wait on a service nobody answers"
# configd has its own Intel half and runs natively, so its Apple-silicon-only plug-ins never load. One of them
# answers com.apple.network.EAPOLController. With that service listed and nobody behind it, the first question
# Wi-Fi's automatic join asks waits for ever and no network is ever joined. Without the entry the question fails at
# once and the join goes on. Personal WPA2/WPA3 networks do not use it; 802.1X networks are not served on a PC.
drop_service() {  # <job path> <service name>
  local lf=$1 svc=$2 f t b
  f=$(r "$lf"); [ -f "$f" ] || die "$lf is missing on this system"
  if ! "$PB" -c "Print :MachServices:$svc" "$f" >/dev/null 2>&1; then echo "  already without $svc: $lf"; return 0; fi
  if [ "$MODE" != "--apply" ]; then echo "  would edit: $lf"; return 0; fi
  t=$(mktemp "$NM_WORK/job.XXXXXX") && cp "$f" "$t" || die "copy of $lf"
  "$PB" -c "Delete :MachServices:$svc" "$t" >/dev/null || die "could not edit $lf"
  /usr/bin/plutil -lint "$t" >/dev/null || die "the edited $lf does not parse; not installed"
  "$PB" -c "Print :MachServices:$svc" "$t" >/dev/null 2>&1 && die "the edit of $lf did not take; not installed"
  b="$ORIG$lf"
  if [ ! -f "$b" ]; then mkdir -p "$(dirname "$b")" && cp -p "$f" "$b" || die "could not keep the original of $lf"; fi
  place 644 "$t" "$f"; rm -f "$t"
  say "edited $lf"
}
drop_service /System/Library/LaunchDaemons/com.apple.configd.plist com.apple.network.EAPOLController

echo "== 3d. a framework file stock macOS does not have"
# Early hand-built systems carry an Apple-silicon-only copy of this framework's binary, taken out of the shared cache
# without its export table. Stock macOS has no file there. With the copy in place the Find My daemon binds nothing
# from it and stops every few seconds; without it the daemon runs. The copy is kept beside the originals.
drop_stray() {  # <path>
  local lf=$1 f b
  f=$(r "$lf"); [ -f "$f" ] || { echo "  not there (as on stock): $lf"; return 0; }
  if [ "$MODE" != "--apply" ]; then echo "  would move away: $lf"; return 0; fi
  b="$STATE/stray$lf"
  mkdir -p "$(dirname "$b")" && cp -p "$f" "$b" || die "could not keep a copy of $lf"
  rm -f "$f" || die "could not move $lf away"
  say "moved away $lf"
}
drop_stray /System/Library/PrivateFrameworks/SPMirrorEntities.framework/Versions/A/SPMirrorEntities

echo "== 3e. Bluetooth keyboards and mice pair on a USB Bluetooth adapter"
# After a Bluetooth LE device connects, macOS moves the link to the 2M radio mode before it pairs. USB adapters on
# PCs (Realtek here) never finish that switch, so the link is never ready and pairing times out after 30 s. With
# Bluetooth's own Stack/force1M setting the link stays on 1M and pairs. The setting is merged into the file; other
# keys in it are kept.
bt_force1m() {
  local lf=/private/var/root/Library/Preferences/com.apple.MobileBluetooth.debug.plist f t
  f=$(r "$lf")
  if [ -f "$f" ] && [ "$("$PB" -c "Print :Stack:force1M" "$f" 2>/dev/null)" = true ]; then echo "  already set: $lf"; return 0; fi
  if [ "$MODE" != "--apply" ]; then echo "  would set Stack:force1M in $lf"; return 0; fi
  mkdir -p "$(dirname "$f")" || die "could not make the folder for $lf"
  t=$(mktemp "$NM_WORK/bt.XXXXXX") || die "temp file for $lf"
  if [ -f "$f" ]; then cp "$f" "$t" || die "copy of $lf"; else rm -f "$t"; fi
  "$PB" -c "Print :Stack" "$t" >/dev/null 2>&1 || "$PB" -c "Add :Stack dict" "$t" >/dev/null || die "could not edit $lf"
  "$PB" -c "Delete :Stack:force1M" "$t" >/dev/null 2>&1
  "$PB" -c "Add :Stack:force1M bool true" "$t" >/dev/null || die "could not edit $lf"
  /usr/bin/plutil -lint "$t" >/dev/null || die "the edited $lf does not parse; not installed"
  place 600 "$t" "$f"; rm -f "$t"
  say "set Stack:force1M in $lf"
}
bt_force1m

echo "== 4. stock: Apple's programs stay Apple's"
# Earlier kits replaced Apple's arm64-only programs with routes. The kernel's exec hook now runs them unmodified from
# the first boot task on, so each Apple program kept in the originals folder goes back, after the file in place is
# backed up. Only Mach-O files on the system volume are put back: the launchd jobs below stay edited (the window
# server and login window gates, the spotlight helpers' library) and files on the data volume are this kit's own.
KEEP_EDITED=" /System/Library/LaunchDaemons/com.apple.WindowServer.plist /System/Library/LaunchDaemons/com.apple.loginwindow.plist /System/Library/LaunchAgents/com.apple.corespotlightd.plist /System/Library/LaunchAgents/com.apple.managedcorespotlightd.plist "
# Two programs need their own entitlements on the process, which only a route carries; they are handled in 4b.
# system_profiler: Apple's file has its own Intel half, and it runs each report as a child of itself, so without a
# route those children run natively and System Information and `system_profiler` report an Intel machine ("Chip:
# Unknown", model "Mac") instead of this Mac's chip and model.
# lsd: Apple's file has its own Intel half, so without a route it runs natively and LaunchServices marks every
# ARM-only app it registers "unsupported" (System Settings by bundle id, widgets, menu bar items all disappear).
# hybridsearchd: Apple's file has an Intel half that refuses to run on this build, and the exec hook only hosts
# programs without one, so without a route search's helper never starts.
KEEP_ROUTED="/usr/sbin/system_profiler /usr/libexec/lsd /usr/libexec/hybridsearchd /System/Library/CoreServices/talagentd /System/Library/CoreServices/diagnostics_agent /System/Library/CoreServices/NotificationCenter.app/Contents/MacOS/NotificationCenter"
# 4a. A kit from before the exec hook kept "originals" that were themselves routes, and left routes on the system
# volume with no original at all. Putting those back would put an old interpreter back. A route is Apple's universal
# file with one Intel half added: a2x/unroute takes that half out, and the result is accepted only when it carries
# Apple's signature. Each missing original is made here, so the loop below puts back Apple's files and nothing else.
UNR="$HERE/a2x/unroute"
[ -x "$UNR" ] || die "a2x/unroute is missing from the kit"
is_route() { [ "$("$UNR" --check "$1" 2>/dev/null | cut -c1-6)" = "route " ]; }
# Apple's signature on the file made from the route at $2. A bundle's main program is bound to the bundle's
# Info.plist, so outside the bundle it is checked in a scratch bundle holding that Info.plist and nothing else.
apple_signed() { local cand=$1 real=$2 b t rc
  /usr/bin/codesign -v -R="anchor apple" "$cand" >/dev/null 2>&1 && return 0
  case "$real" in */Contents/MacOS/*) b=${real%/Contents/MacOS/*};; *) return 1;; esac
  [ -f "$b/Contents/Info.plist" ] || return 1
  t=$(mktemp -d "$NM_WORK/sig.XXXXXX") || return 1
  mkdir -p "$t/b.${b##*.}/Contents/MacOS" "$t/b.${b##*.}/Contents/_CodeSignature" \
    && cp "$b/Contents/Info.plist" "$t/b.${b##*.}/Contents/" && cp "$cand" "$t/b.${b##*.}/Contents/MacOS/${real##*/}" || { rm -rf "$t"; return 1; }
  [ -f "$b/Contents/_CodeSignature/CodeResources" ] && cp "$b/Contents/_CodeSignature/CodeResources" "$t/b.${b##*.}/Contents/_CodeSignature/"
  /usr/bin/codesign -v --ignore-resources -R="anchor apple" "$t/b.${b##*.}" >/dev/null 2>&1; rc=$?
  rm -rf "$t"; return $rc; }
ufound=0; uhave=0; umade=0; ufail=0
while IFS= read -r -d '' f; do
  is_route "$f" || continue
  lf=${f#"$SYS"}
  ufound=$((ufound+1)); o="$ORIG$lf"
  if [ -f "$o" ] && ! is_route "$o"; then uhave=$((uhave+1)); continue; fi
  if [ "$MODE" != "--apply" ]; then umade=$((umade+1)); continue; fi
  mkdir -p "$(dirname "$o")" && rm -f "$o.ggorig" && "$UNR" "$f" "$o.ggorig" >/dev/null 2>&1 && apple_signed "$o.ggorig" "$f" \
    && chown "$(stat -f %u:%g "$f")" "$o.ggorig" && chmod "$(stat -f %Lp "$f")" "$o.ggorig" && mv -f "$o.ggorig" "$o" \
    && umade=$((umade+1)) || { rm -f "$o.ggorig"; ufail=$((ufail+1)); echo "  no Apple original could be made for $lf"; }
done < <(find -x "$SYS/System" "$SYS/usr" "$SYS/bin" "$SYS/sbin" \( -path "$SYS/usr/local" -o -path "$SYS/System/Volumes" \) -prune \
           -o -type f \( -perm +111 -o -name '*.dylib' \) -size +8k -print0 2>/dev/null)
say "originals: $ufound routes from earlier installs, $uhave with Apple's file kept, $umade $([ "$MODE" = "--apply" ] && echo 'made' || echo 'to make'), $ufail failed"
[ "$ufail" = 0 ] || die "$ufail Apple originals could not be made; nothing was put back"
rwant=0; rsame=0; rdone=0; rfail=0; rstale=0
if [ -d "$ORIG" ]; then
  while IFS= read -r -d '' o; do
    lf=${o#"$ORIG"}
    case "$KEEP_EDITED" in *" $lf "*) continue;; esac
    case " $KEEP_ROUTED " in *" $lf "*) continue;; esac
    case "$lf" in /Library/*|/usr/local/*|/private/var/*|/Users/*) continue;; esac
    /usr/bin/file -b "$o" | /usr/bin/grep -q 'Mach-O' || continue
    # an original that is still a route is never put back (a dry run counts the ones 4a will make)
    if is_route "$o"; then rstale=$((rstale+1)); continue; fi
    f=$(r "$lf"); rwant=$((rwant+1))
    if [ -f "$f" ] && cmp -s "$o" "$f"; then rsame=$((rsame+1)); continue; fi
    if [ "$MODE" != "--apply" ]; then rdone=$((rdone+1)); continue; fi
    backup_current "$f" "$o" || { rfail=$((rfail+1)); echo "  could not keep a copy of $lf"; continue; }
    cp -p "$o" "$f.ggstock" && mv -f "$f.ggstock" "$f" && cmp -s "$o" "$f" && rdone=$((rdone+1)) \
      || { rm -f "$f.ggstock"; rfail=$((rfail+1)); echo "  could not put back $lf"; }
  done < <(find "$ORIG" -type f -print0)
fi
rm -f "$SIGNED" "$SIGNED.r"
[ "$rstale" = 0 ] || say "stock: $rstale kept files are routes, not Apple's - $([ "$MODE" = "--apply" ] && echo 'left out' || echo 'made in 4a when applied')"
say "stock: $rwant Apple programs kept from earlier installs, $rsame already Apple's, $rdone $([ "$MODE" = "--apply" ] && echo 'put back' || echo 'to put back'), $rfail failed"
[ "$rfail" = 0 ] || die "$rfail Apple programs could not be put back; the files in place are unchanged or backed up"

echo "== 4b. programs that keep a route"
# Without talagentd the menu bar shows no Apple menu and no application menus; without its route NotificationCenter is
# ended by the system about once a minute. Apple's file is kept in the originals folder first and put back in place,
# and the route is built from it there: a program inside an app bundle must be signed from inside the bundle, or the
# signature is bound to an Info.plist that is not there and the program is refused at start.
kdone=0; kfail=0
for lf in $KEEP_ROUTED; do
  f=$(r "$lf"); o="$ORIG$lf"
  [ -f "$f" ] || { echo "  not on this system: $lf"; continue; }
  if [ "$MODE" != "--apply" ]; then echo "  would route $lf"; continue; fi
  if [ ! -f "$o" ]; then
    # A route is told by its Intel half's signature (mkroute signs it as .a2xhost-mac), not by having an Intel half:
    # some of Apple's own programs (system_profiler) ship one.
    if [ "$(/usr/bin/codesign -dv -a x86_64 "$f" 2>&1 | sed -n 's/^Identifier=//p')" = ".a2xhost-mac" ]; then kfail=$((kfail+1)); echo "  $lf is not Apple's file and no original is kept"; continue; fi
    mkdir -p "$(dirname "$o")" && cp -p "$f" "$o" || { kfail=$((kfail+1)); echo "  could not keep Apple's $lf"; continue; }
  fi
  cmp -s "$o" "$f" || { cp -p "$o" "$f.ggapple" && mv -f "$f.ggapple" "$f"; } || { rm -f "$f.ggapple"; kfail=$((kfail+1)); echo "  could not put Apple's $lf in place"; continue; }
  if /bin/bash "$HERE/a2x/mkroute.sh" "$HERE/a2x/a2xhost-mac.unsigned" "$f" "$f.ggroute" \
     && chown root:wheel "$f.ggroute" && chmod 755 "$f.ggroute" && unquarantine "$f.ggroute" && mv -f "$f.ggroute" "$f"; then kdone=$((kdone+1))
  else rm -f "$f.ggroute"; kfail=$((kfail+1)); echo "  could not route $lf"; fi
done
say "routes kept: $kdone made, $kfail failed"
[ "$kfail" = 0 ] || die "$kfail programs that need a route could not be routed"

echo "== 5. not done by this script"
echo "  the exec-hook kernel extension and the NVIDIA kernel extensions load through the boot loader (1401 builds that)"
echo "  the NVIDIA driver bundle and its settings come from the driver package"
[ "$MODE" = "--apply" ] && [ "$RUNBK_USED" = 1 ] && say "BACKUP the files this install replaced are kept in ${RUNBK#"$DATA"}"
[ "$MODE" = "--apply" ] && say "installed; restart to finish" || echo "dry run finished; nothing was changed. Run again with --apply to install."

