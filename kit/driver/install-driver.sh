#!/bin/bash
# Installs the NVIDIA driver for macOS 27 from this package. Dry run unless --apply is given; --uninstall puts
# everything back. --local-ai also stages Local AI (step 3c); without it Local AI is left out.
# usage: install-driver.sh [--payload <this folder>] [--system <volume> --data <volume>] [--local-ai]
#        [--legacy-nvidia | --no-legacy-nvidia] [--dry-run | --apply | --uninstall]
# --legacy-nvidia: the experimental driver for Maxwell and Pascal cards (NVIDIA's own 387 resource manager behind
# NullMoth's bridge). On a machine with such a card, and no card the standard driver takes, the package's Maxwell/Pascal
# collection (payload-legacy, MANIFEST-legacy) is installed in place of the standard one, with its five extensions in
# /Library/Extensions. The choice is remembered for later installs; --no-legacy-nvidia takes it back. Golden Gate passes the
# request as GG_LEGACY_NVIDIA=1 in the environment (as GG_EFIKIND); an option on the command line wins over it.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
MODE=dry; SYS=""; DATA=""; PKG=""; FILES=""; MAN=""; AI=0; LEGREQ=""
while [ $# -gt 0 ]; do
  case "$1" in
    --apply|--uninstall) MODE=$1;;
    --dry-run|dry) MODE=dry;;
    --local-ai) AI=1;;                       # opt-in: the user asked for Local AI (the app's question, Golden Gate's --local-ai yes)
    --system) SYS=${2:-}; shift;;
    --data) DATA=${2:-}; shift;;
    --payload) PKG=${2:-}; shift;;
    --legacy-nvidia) LEGREQ=1;;
    --no-legacy-nvidia) LEGREQ=0;;
    --esp) shift;;                           # given by Golden Gate to every installer it runs; not used here
    *) echo "STOP: usage: install-driver.sh [--payload <folder>] [--system <volume> --data <volume>] [--local-ai] [--legacy-nvidia | --no-legacy-nvidia] [--dry-run | --apply | --uninstall]"; exit 1;;
  esac
  shift
done
SYS=${SYS%/}; DATA=${DATA%/}
PKG=${PKG:-$HERE}; PKG=${PKG%/}; FILES=${FILES:-$PKG/payload}; FILES=${FILES%/}; MAN=${MAN:-$PKG/MANIFEST}
LMAN=$PKG/MANIFEST-legacy; LFILES=$PKG/payload-legacy   # the Maxwell/Pascal collection and its five extensions
if [ -n "$SYS" ] || [ -n "$DATA" ]; then
  [ -n "$SYS" ] && [ -n "$DATA" ] || { echo "STOP: --system and --data are given together"; exit 1; }
  [ -f "$SYS/System/Library/CoreServices/SystemVersion.plist" ] || { echo "STOP: $SYS is not a macOS system volume"; exit 1; }
  [ -d "$DATA/Library" ] || { echo "STOP: $DATA is not a macOS data volume"; exit 1; }
fi
# >>> common.sh ownpath
r() { case "$1" in /Library|/usr/local|/private/var|/Users|/Library/*|/usr/local/*|/private/var/*|/Users/*) printf '%s' "$DATA$1";; *) printf '%s' "$SYS$1";; esac; }
# <<< common.sh ownpath
STATE=$(r /Library/NullMoth/golden-gate/driver)
ORIG=$STATE/orig; ADDED=$STATE/added.list; DIRS=$STATE/added-dirs.list; LOG=$STATE/install.log
LMARK=$STATE/legacy-nvidia   # present while the user's choice is the Maxwell/Pascal driver
SHARED=/Library/GPUBundles/NVIDIAShared.bundle; AIROPT=/Library/GPUBundles/nvmtl/air-opt
say() { echo "$*"; if [ "$MODE" != dry ] && [ -d "$STATE" ]; then echo "$(date '+%F %T') $*" >> "$LOG"; fi; }
# >>> common.sh kitdie
die() { say "STOP: $*"; exit 1; }
# <<< common.sh kitdie
sum() { /sbin/md5 -q "$1" 2>/dev/null; }
# The AuxKC loader and its job: the kit's own names, and removal of the earlier Apple-named ones by content.
. "$HERE/auxkcload-job.sh" || die "auxkcload-job.sh is missing next to this script"
# Every file an install replaces is kept, never deleted: the copy that was in place goes to a dated folder under
# /Library/NullMoth/backups, which the installer names at the end. (The originals kept above are the files from before
# the first install, for uninstall; these are the ones each later install replaced.)
RUNBK=$(r /Library/NullMoth/backups)/driver-$(date +%Y%m%d-%H%M%S); RUNBK_USED=0
backup_current() { local d; d=$(r "$1"); [ -e "$d" ] || [ -L "$d" ] || return 0
  mkdir -p "$RUNBK$(dirname "$1")" && cp -pP "$d" "$RUNBK$1" && RUNBK_USED=1; }
# The NVIDIA auxiliary kernel collection is linked against one boot kernel collection and is refused at start by any
# other. On the macOS that is running, a collection that matches the boot collection it started from is never
# replaced by one that does not: that turns the desktop off at the next start (no NVIDIA driver, no window server).
kc_bootid() { LC_ALL=C grep -a -A2 '<key>_BootKCID</key>' "$1" 2>/dev/null | sed -n 3p | tr -d ' \t' | base64 -D 2>/dev/null | xxd -p | tr a-f A-F; }
booted_kcid() { /usr/sbin/sysctl -n kern.kernelcacheuuid 2>/dev/null | tr -d '-' | tr a-f A-F; }
AUXKC=/Library/KernelCollections/AuxiliaryKernelExtensions.kc
# >>> common.sh kcset
# The auxiliary kernel collection is ONE file shared by every NullMoth package (driver, igpu, apple). A package that links
# it from only its own extensions drops the ones an earlier package placed there, so each links the union. Before it
# writes anything it also refuses a union in which two different bundles define the same OSMetaClass: kmutil links such a
# collection without complaint and the kernel refuses it at start.
KC_NM=${KC_NM:-/usr/bin/nm}
KC_PB=/usr/libexec/PlistBuddy
kc_bundle_id() { "$KC_PB" -c 'Print :CFBundleIdentifier' "$1/Contents/Info.plist" 2>/dev/null; }
# kc_installed_kexts <data volume, or empty for the running system> <this package: driver|igpu|apple>: the extensions the
# OTHER packages placed in /Library/Extensions and that are still there, one folder per line
kc_installed_kexts() {
  local d=${1%/} me=$2 n st k
  for n in driver igpu apple; do
    [ "$n" = "$me" ] && continue
    st="$d/Library/NullMoth/golden-gate/$n/added.list"; [ -f "$st" ] || continue
    sed -E -n 's#^(D:)?(/Library/Extensions/[^/]+\.kext)(/.*)?$#\2#p' "$st"
  done | sort -u | while IFS= read -r k; do [ -d "$d$k" ] && printf '%s\n' "$d$k"; done
  return 0
}
# kc_classes <extension folder>: the OSMetaClass names its executable defines (the __ZN<n><Name>10gMetaClassE symbols)
kc_classes() {
  local exe
  exe=$("$KC_PB" -c 'Print :CFBundleExecutable' "$1/Contents/Info.plist" 2>/dev/null) || return 0
  [ -f "$1/Contents/MacOS/$exe" ] || return 0
  { "$KC_NM" -gU -arch x86_64 "$1/Contents/MacOS/$exe" 2>/dev/null || "$KC_NM" -gU "$1/Contents/MacOS/$exe" 2>/dev/null; } \
    | sed -E -n 's/^.* [A-Za-z] __ZN[0-9]+(.*)10gMetaClassE$/\1/p' | sort -u
}
# kc_clash_gate: extension folders on stdin, one per line. Prints one line per class that two different bundle ids define
# and returns 1; the same bundle id twice (one extension in two places) is not a clash.
kc_clash_gate() {
  local k id c
  while IFS= read -r k; do
    [ -d "$k" ] || continue; id=$(kc_bundle_id "$k"); [ -n "$id" ] || continue
    kc_classes "$k" | while IFS= read -r c; do printf '%s\t%s\t%s\n' "$c" "$id" "${k##*/}"; done
  done | sort -u | awk -F'\t' '{ if (($1 in id) && id[$1] != $2) { print nm[$1] " (" id[$1] ") and " $3 " (" $2 ") both define the class " $1; bad = 1 } else { id[$1] = $2; nm[$1] = $3 } } END { exit bad }'
}
# <<< common.sh kcset
# >>> common.sh legacynv
# legacynv_pick <asked for: 1 or anything else> <NVIDIA device ids, four hex digits each...>: prints "legacy", or
# "standard: <why>". The Maxwell/Pascal collection is chosen only when the user asked for it, a Maxwell or Pascal card is
# present (device id 1340-1d7f, the bridge's own range), and no card the standard driver takes (1e00 and up) is in the
# machine too: the two resource managers are never put together. Kepler (below 1340) and Volta (1d80-1dff) never count.
legacynv_pick() {
  local opt=$1 id n lg="" std=""; shift
  for id in "$@"; do
    printf '%s' "$id" | grep -Eq '^[0-9A-Fa-f]{4}$' || continue
    n=$((16#$id))
    if [ "$n" -ge $((16#1340)) ] && [ "$n" -lt $((16#1d80)) ]; then lg=${lg:-$id}
    elif [ "$n" -ge $((16#1e00)) ]; then std=${std:-$id}; fi
  done
  if [ -z "$lg" ]; then echo "standard: no Maxwell or Pascal card"
  elif [ "$opt" != 1 ]; then echo "standard: the Maxwell/Pascal card $lg is here and its experimental driver was not asked for"
  elif [ -n "$std" ]; then echo "standard: the card $std that the standard driver takes is in this machine too, and the Maxwell/Pascal driver is never combined with it"
  else echo legacy; fi
}
# legacynv_ids: the device ids of the NVIDIA cards on the PCI bus, upper-case, one per line
legacynv_ids() {
  ioreg -c IOPCIDevice -r -d 1 -l -w 0 2>/dev/null | awk '
    function flush() { if (v == "de100000" && d != "") print toupper(substr(d, 3, 2) substr(d, 1, 2)); v = ""; d = "" }
    /\+-o / { flush() }
    /"vendor-id" = </ { s = $0; sub(/.*</, "", s); sub(/>.*/, "", s); v = s }
    /"device-id" = </ { s = $0; sub(/.*</, "", s); sub(/>.*/, "", s); d = s }
    END { flush() }'
}
# <<< common.sh legacynv
# The five extensions of the Maxwell/Pascal collection. Nothing else may be named by MANIFEST-legacy except the
# collection itself.
LEGKEXTS="NVDAStartupWeb NVDAResmanWeb NVDAGM100HalWeb NVDAGP100HalWeb NVRMLegacy"
legacy_path() { local n
  [ "$1" = "$AUXKC" ] && return 0
  case "$1" in /Library/Extensions/*.kext/*) n=${1#/Library/Extensions/}; n=${n%%.kext/*};; *) return 1;; esac
  case " $LEGKEXTS " in *" $n "*) return 0;; esac; return 1; }
excluded() { case "$1" in "$SHARED"|"$SHARED"/*|"$AIROPT"|*/.NVMTLDriver.*|*/aircache/*|*/spvcache/*) return 0;; esac; return 1; }

# Local AI (opt-in, --local-ai): Hackintosh-cuda by GeekAudio, llama.cpp on the NVIDIA card through CUDA over the
# driver's NVK, bundled with his permission. The package ships as he packaged it, ai/<name>.zip with its own LICENSE and
# NOTICE, and is never unpacked or changed here. ai_install.sh beside this script is the NVIDIA driver's own Local AI
# step, carried unchanged: it has no macOS version check, and its pinned SHA-256 is what both it and this step check
# the zip against. This installer only stages the two in /Library/NullMoth/ai on the data volume it was given, as the
# driver's install.sh does with --stage-only: the per-user step unpacks the package and runs a GPU test, so it runs
# after the restart, on the driver this install put in place. Golden Gate's finish step runs this from macOS 26
# against macOS 27's volumes, which is why the files are copied here and not by ai_install.sh as root (that writes the
# running system's /Library). Local AI never stops or undoes the driver install: every refusal is one line, and the
# driver goes on.
AIDEST=/Library/NullMoth/ai; AIMARK=$STATE/local-ai
ai_name_ok() { case "$1" in Hackintosh-cuda-v[0-9]*) case "$1" in *[!A-Za-z0-9._-]*) return 1;; esac; return 0;; esac; return 1; }
ai_stage() {
  local src=$PKG/ai_install.sh name sha zip base d f n s m
  [ -f "$src" ] && [ ! -L "$src" ] || { say "  Local AI: this driver package does not carry it; not staged"; return 1; }
  name=$(sed -n 's/^NAME=//p' "$src" | head -n 1); sha=$(sed -n 's/^ZIP_SHA=//p' "$src" | head -n 1)
  ai_name_ok "$name" || { say "  Local AI: ai_install.sh names no package; not staged"; return 1; }
  case "$sha" in *[!0-9a-f]*|'') sha=bad;; esac
  [ ${#sha} = 64 ] || { say "  Local AI: ai_install.sh has no SHA-256 pinned for $name (the kit was not made with stage-ai.sh); not staged"; return 1; }
  zip=$PKG/ai/$name.zip
  [ -f "$zip" ] && [ ! -L "$zip" ] || { say "  Local AI: $name.zip is not in this driver package; not staged"; return 1; }
  [ "$(/usr/bin/shasum -a 256 "$zip" 2>/dev/null | awk '{print $1}')" = "$sha" ] \
    || { say "  Local AI: $name.zip differs from the SHA-256 ai_install.sh pins; not staged"; return 1; }
  base=$(r /Library/NullMoth); d=$(r "$AIDEST")
  if [ "$MODE" != "--apply" ]; then echo "  would stage Local AI ($name, ${sha:0:12}) in $d"; return 0; fi
  for f in "$base" "$d" "$d/$name.zip" "$d/ai_install.sh"; do
    [ -L "$f" ] && { say "  Local AI: $f is a link; nothing was written through it and Local AI was not staged"; return 1; }
  done
  mkdir -p "$d" && chown root:wheel "$base" "$d" && chmod 755 "$base" "$d" \
    || { say "  Local AI: could not make $d; not staged"; return 1; }
  for f in "$name.zip:$zip:644" "ai_install.sh:$src:755"; do
    IFS=: read -r n s m <<EOF
$f
EOF
    rm -f "$d/$n.ggnew"
    cp "$s" "$d/$n.ggnew" && chown root:wheel "$d/$n.ggnew" && chmod "$m" "$d/$n.ggnew" && unquarantine "$d/$n.ggnew" \
      && mv -fh "$d/$n.ggnew" "$d/$n" \
      || { rm -f "$d/$n.ggnew"; say "  Local AI: could not place $AIDEST/$n; not staged"; return 1; }
  done
  [ "$(/usr/bin/shasum -a 256 "$d/$name.zip" 2>/dev/null | awk '{print $1}')" = "$sha" ] \
    || { say "  Local AI: the staged $name.zip does not read back as the pinned one; not staged"; return 1; }
  printf '%s\n' "$name" > "$AIMARK"
  say "  Local AI staged in $AIDEST ($name). After macOS 27 starts with this driver, run as yourself: $AIDEST/ai_install.sh"
}
# --uninstall: takes back only what ai_stage placed (the record in the state folder names the package). An install the
# user made in their own Library (~/Library/Application Support/GeekAudio) is theirs and stays.
ai_unstage() {
  local d name; d=$(r "$AIDEST")
  [ -f "$AIMARK" ] || return 0
  name=$(head -n 1 "$AIMARK"); ai_name_ok "$name" || { echo "  Local AI: the record of what was staged is not readable; $d left alone"; return 0; }
  [ -L "$d" ] && { echo "  Local AI: $d is a link; left alone"; return 0; }
  rm -f "$d/$name.zip" "$d/ai_install.sh"; rmdir "$d" 2>/dev/null
  echo "  removed the staged Local AI from $AIDEST (an install in a user's own Library stays)"
}

[ "$(id -u)" = 0 ] || die "run with sudo"
if [ "$(stat -f %z "$LOG" 2>/dev/null || echo 0)" -gt 1048576 ]; then tail -c 524288 "$LOG" > "$LOG.cap" 2>/dev/null && mv -f "$LOG.cap" "$LOG"; fi
[ "$(/usr/sbin/sysctl -n hw.cputype 2>/dev/null)" = 7 ] || die "this installs on an Intel machine"
if [ -n "$SYS" ]; then BUILD=$(/usr/bin/plutil -extract ProductBuildVersion raw -o - "$SYS/System/Library/CoreServices/SystemVersion.plist" 2>/dev/null)
else BUILD=$(sw_vers -buildVersion); fi
KITBUILD=$(sed -n 's/^BuildVersion:[[:space:]]*//p' "$PKG/BUILT-ON.txt" 2>/dev/null)
[ -n "$KITBUILD" ] || die "the driver package has no BUILT-ON.txt"
[ "$BUILD" = "$KITBUILD" ] || die "this driver is for macOS build $KITBUILD and ${SYS:-this machine} has ${BUILD:-no readable build}; its kernel collection would not load"
[ -f "$MAN" ] || die "the driver package has no MANIFEST ($MAN)"

TMPM=$(mktemp /tmp/gg-driver-man.XXXXXX) && LLIST=$(mktemp /tmp/gg-driver-leg.XXXXXX) && MANP=$(mktemp /tmp/gg-driver-mp.XXXXXX) \
  || die "no temporary file"
LIST=""; ICON_LIST=""
trap 'rm -f "$TMPM" "$LLIST" "$MANP" ${LIST:+"$LIST"} ${ICON_LIST:+"$ICON_LIST"}' EXIT
WMAN=$MAN   # the manifest this run works from: MANIFEST, or MANIFEST with the Maxwell/Pascal collection in place of the standard one
walk() { local fn=$1 src=${2:-$WMAN} line kind rest a b path
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue;; esac
    kind=${line%% *}; rest=${line#* }; a=""; b=""
    case "$kind" in
      F) a=${rest%% *}; rest=${rest#* }; b=${rest%% *}; path=${rest#* }
           case "$a" in [0-7][0-7][0-7]) ;; *) die "MANIFEST: bad mode in: $line";; esac
           case "$b" in *[!0-9a-f]*|'') die "MANIFEST: bad checksum in: $line";; esac; [ ${#b} = 32 ] || die "MANIFEST: bad checksum in: $line";;
      L) a=${rest%% *}; path=${rest#* }
         case "$a" in ''|*/*|.|..) die "MANIFEST: a link may only name a file beside it: $line";; esac;;
      E) a=${rest%% *}; path=${rest#* }
         case "$a" in [0-7][0-7][0-7]) ;; *) die "MANIFEST: bad mode in: $line";; esac;;
      *) die "MANIFEST: unknown entry: $line";;
    esac
    case "$path" in /*) ;; *) die "MANIFEST: not a full path: $line";; esac
    case "$path" in */../*|*/..|*/./*|*//*|*/) die "MANIFEST: not a plain path: $line";; esac
    excluded "$path" && die "MANIFEST names a file that is never installed: $path"
    "$fn" "$kind" "$a" "$b" "$path"
  done < "$src"
}
# walk helpers: the path of each entry; the entry written back as a MANIFEST line
pathof() { printf '%s\n' "$4"; }
lineof() { case "$1" in F) printf 'F %s %s %s\n' "$2" "$3" "$4";; *) printf '%s %s %s\n' "$1" "$2" "$4";; esac; }
# Uninstall works from both lists: whatever this package placed, standard or Maxwell/Pascal, is put back.
if [ "$MODE" = "--uninstall" ] && [ -f "$LMAN" ]; then
  walk pathof "$MAN" > "$MANP"
  cp "$MAN" "$TMPM" || die "no temporary file"
  addnew() { grep -Fxq -- "$4" "$MANP" || lineof "$@" >> "$TMPM"; }
  walk addnew "$LMAN"
  WMAN=$TMPM
fi

if [ "$MODE" = "--uninstall" ]; then
  [ -d "$STATE" ] || die "nothing to uninstall: $STATE does not exist"
  restored=0; removed=0; failed=0
  undo() { local path=$4 d; d=$(r "$4")
    # A file the install made immutable (the aux collection) can be neither removed nor replaced until it is unlocked.
    if [ -f "$d" ] && [ ! -L "$d" ]; then chflags noschg,nouchg "$d" 2>/dev/null || true; fi
    if [ -f "$ADDED" ] && grep -Fxq -- "$path" "$ADDED"; then
      if [ -e "$d" ] || [ -L "$d" ]; then rm -f "$d" && removed=$((removed+1)) || failed=$((failed+1)); fi
    elif [ -e "$ORIG$path" ] || [ -L "$ORIG$path" ]; then
      rm -f "$d.ggrestore"; cp -pP "$ORIG$path" "$d.ggrestore" && mv -fh "$d.ggrestore" "$d" && restored=$((restored+1)) || { rm -f "$d.ggrestore"; failed=$((failed+1)); }
    fi; }
  walk undo
  # the loader job and program under the kit's own names: removed only when the job is the file this kit writes
  # The loader is one job for every package: it stays while another package's extensions are still installed.
  if [ -n "$(kc_installed_kexts "$DATA" driver)" ]; then
    echo "  the collection loader is kept: another package's extensions still use it"
  elif [ -f "$(r "$AUX_JOB_PATH")" ] && aux_job_text | cmp -s - "$(r "$AUX_JOB_PATH")"; then
    [ -n "$SYS" ] || /bin/launchctl bootout "system/$AUX_LABEL" >/dev/null 2>&1
    rm -f "$(r "$AUX_JOB_PATH")" "$(r "$AUX_BIN_PATH")" && removed=$((removed+2)) || failed=$((failed+1))
  fi
  [ "$failed" = 0 ] || die "$failed files could not be put back; the kept originals are still in $ORIG"
  for n in "$SHARED" "$AIROPT"; do
    if [ -e "$ORIG$n" ]; then
      [ ! -e "$(r "$n")" ] || die "$n is installed and the kept one is still in $ORIG; move one of them away and run --uninstall again"
      mv "$ORIG$n" "$(r "$n")" || die "could not put $n back"; restored=$((restored+1))
    fi
  done
  if [ -f "$DIRS" ]; then /usr/bin/tail -r "$DIRS" | while IFS= read -r p; do [ -n "$p" ] && rmdir "$(r "$p")" 2>/dev/null; done; fi
  ai_unstage
  rm -rf "$STATE"
  echo "restored $restored files and removed $removed that the driver added; restart to finish"
  exit 0
fi

echo "== 0. which kernel collection: standard, or the experimental Maxwell/Pascal one"
# Asked for on this run (--legacy-nvidia / --no-legacy-nvidia), else what an earlier install was asked for.
LOPT=0; [ -f "$LMARK" ] && LOPT=1
[ "${GG_LEGACY_NVIDIA:-}" = 1 ] && LOPT=1
case "$LEGREQ" in 1) LOPT=1;; 0) LOPT=0;; esac
NV_IDS=$(legacynv_ids)
# shellcheck disable=SC2086 # one device id per word
PICK=$(legacynv_pick "$LOPT" $NV_IDS)
# Asked for, but the package has no collection (it is made from macOS 26 by Golden Gate; macOS 27 cannot link one):
# the standard collection, never a machine without a display driver.
if [ "$PICK" = legacy ] && { [ ! -f "$LMAN" ] || [ ! -d "$LFILES" ]; }; then
  PICK="standard: the Maxwell/Pascal driver was asked for, but this package carries no Maxwell/Pascal collection (it is made from macOS 26 by Golden Gate)"
  echo "  STANDARD INSTEAD: ${PICK#standard: }"
fi
if [ "$PICK" = legacy ]; then
  leg_ok() { legacy_path "$4" || die "MANIFEST-legacy names a file outside the Maxwell/Pascal collection and its five extensions: $4"
    [ "$1" = F ] || die "MANIFEST-legacy may only list files: $4"; }
  walk leg_ok "$LMAN"
  walk pathof "$LMAN" > "$LLIST"
  grep -Fxq -- "$AUXKC" "$LLIST" || die "MANIFEST-legacy has no kernel collection ($AUXKC)"
  for k in $LEGKEXTS; do grep -q "^/Library/Extensions/$k\.kext/Contents/MacOS/$k\$" "$LLIST" || die "MANIFEST-legacy has no $k.kext"; done
  # MANIFEST without its standard collection, then the Maxwell/Pascal collection and extensions
  notkc() { [ "$4" = "$AUXKC" ] || lineof "$@"; }
  { walk notkc "$MAN"; cat "$LMAN"; } > "$TMPM" || die "no temporary file"
  WMAN=$TMPM
  say "  the experimental Maxwell/Pascal collection: $(grep -c . "$LLIST") files from payload-legacy (NVIDIA 387 resource manager and NVRMLegacy)"
else
  say "  the standard collection (${PICK#standard: })"
fi
srcof() { if grep -Fxq -- "$1" "$LLIST"; then printf '%s' "$LFILES$1"; else printf '%s' "$FILES$1"; fi; }

echo "== 1. the driver files match MANIFEST"
[ -d "$FILES" ] || die "the driver files folder is not there: $FILES"
LIST=$(mktemp /tmp/gg-driver.XXXXXX) || die "no temporary file"
bad=0; nfile=0; nlink=0
verify() { local kind=$1 want=$3 path=$4 f; f=$(srcof "$4")
  printf '%s\n' "$path" >> "$LIST"
  case "$kind" in
    L) nlink=$((nlink+1)); return 0;;
    E) return 0;;
  esac
  if [ -L "$f" ] || [ ! -f "$f" ]; then echo "  missing $path"; bad=$((bad+1)); return 0; fi
  [ "$(sum "$f")" = "$want" ] || { echo "  changed $path"; bad=$((bad+1)); return 0; }
  nfile=$((nfile+1)); }
walk verify
[ "$(sort "$LIST" | uniq -d | wc -l | tr -d ' ')" = 0 ] || die "MANIFEST names a path twice"
left=0; extra=0
# each files folder holds exactly what its own list names (the standard collection stays in payload when the
# Maxwell/Pascal one is installed, and is simply not placed)
walk pathof "$MAN" > "$MANP"
while IFS= read -r f; do p=${f#"$FILES"}
  if excluded "$p"; then left=$((left+1)); continue; fi
  grep -Fxq -- "$p" "$MANP" || { echo "  not in MANIFEST: $p"; extra=$((extra+1)); }
done < <(find "$FILES" \( -type f -o -type l \) -print)
if [ "$PICK" = legacy ]; then
  while IFS= read -r f; do p=${f#"$LFILES"}
    grep -Fxq -- "$p" "$LLIST" || { echo "  not in MANIFEST-legacy: $p"; extra=$((extra+1)); }
  done < <(find "$LFILES" \( -type f -o -type l \) -print)
fi
[ "$bad" = 0 ] || die "$bad driver files are missing or changed"
[ "$extra" = 0 ] || die "$extra files in the files folder are not in MANIFEST"
FWDIR=$(sed -n 's|^\(/Library/NullMoth/nvfw/nvidia/[^/]*\)/[^/]*$|\1|p' "$LIST" | sort -u)
[ -n "$FWDIR" ] || die "MANIFEST installs no card firmware under /Library/NullMoth/nvfw/nvidia; the driver could not start the card"
[ "$(printf '%s\n' "$FWDIR" | wc -l | tr -d ' ')" = 1 ] || die "MANIFEST installs card firmware of more than one version"
for n in gsp_ga10x.bin gsp_tu10x.bin ucodes_ga10x.bin ucodes_tu10x.bin; do
  grep -Fxq -- "$FWDIR/$n" "$LIST" || die "MANIFEST does not install the firmware file $FWDIR/$n"
done
NVRM="$PKG/../Kexts/NVRM.kext/Contents/MacOS/NVRM"
if [ -f "$NVRM" ]; then
  LC_ALL=C grep -a -q -F -- "$FWDIR/gsp_" "$NVRM" || die "the kit's NVRM does not read its firmware from $FWDIR; this package and that NVRM are not of one version"
  fwnote="the kit's NVRM reads it from there"
else fwnote="no NVRM beside this package to compare with"; fi
echo "  firmware: ${FWDIR##*/} ($fwnote)"
echo "  ok: $nfile files, $nlink links$([ "$left" = 0 ] || echo "; $left files in the folder are never installed (NVIDIAShared.bundle, air-opt, hidden work folders, caches)")"

# On 26B123 the CPU renderer leaves only the coloured tiles in System Settings. The old
# exclusion protected layered app icons on other drivers. Match one NVIDIA GPU and
# optionally its own audio function, in either PCI enumeration order.
case "$(printf '%s\n' "$NV_IDS" | paste -sd, -)" in
  2206|2206,1AEF|1AEF,2206) ICON_GPU="RTX 3080";;
  2786|2786,22BC|22BC,2786) ICON_GPU="RTX 4070";;
  *) ICON_GPU="";;
esac
NVMTL_ALLOW=/Library/GPUBundles/nvmtl-allow.txt
ICON_MD=5c26c97a688b7b1f04dec067f1d06fe3
if [ "$BUILD" = 26B123 ] && [ "$PICK" != legacy ] && [ -n "$ICON_GPU" ] \
    && grep -Fxq "F 644 1de7e3b4f0205d2fc29dc76cf923d724 $NVMTL_ALLOW" "$WMAN" \
    && grep -Fxq 'F 755 2495059cf4f9bae5139e0706b1ee7fab /Library/GPUBundles/NVMTLDriver.bundle/Contents/MacOS/NVMTLDriver' "$WMAN" \
    && grep -Fxq 'F 755 908504968c9757d82340911ce5d63fda /Library/GPUBundles/nvmtl/libvulkan_nouveau.dylib' "$WMAN"; then
  ICON_LIST=$(mktemp /tmp/gg-driver-icons.XXXXXX) || die "no temporary file"
  sed '/^# the icon agent draws on the CPU:/d; /^-iconservicesagent$/d' "$FILES$NVMTL_ALLOW" > "$ICON_LIST" \
    && [ "$(sum "$ICON_LIST")" = "$ICON_MD" ] || die "unexpected NVMTL rules after enabling Metal for iconservicesagent"
fi

SYSMNT=${SYS:-/}
if mount | grep -F " on $SYSMNT (" | grep -q 'read-only'; then
  if [ "$MODE" = "--apply" ]; then /sbin/mount -uw "$SYSMNT" 2>/dev/null; mount | grep -F " on $SYSMNT (" | grep -q 'read-only' && die "the system volume is read-only and could not be made writable"; say "system volume remounted writable"
  else echo "  the system volume is read-only: --apply will remount it writable"; fi
fi
if [ "$MODE" = "--apply" ]; then mkdir -p "$ORIG" || die "cannot create $STATE"; chmod 755 "$STATE"; chmod 700 "$ORIG"; touch "$ADDED" "$DIRS"; fi # root only: a kept original keeps its set-id bit, and an old set-id copy must not stay runnable after Apple patches the one in place

parents() { local p=${1%/*} todo="" d
  while [ -n "$p" ] && [ ! -d "$(r "$p")" ]; do todo="$p
$todo"; p=${p%/*}; done
  while IFS= read -r d; do [ -n "$d" ] || continue
    mkdir "$(r "$d")" && chown root:wheel "$(r "$d")" && chmod 755 "$(r "$d")" && echo "$d" >> "$DIRS" || return 1
  done <<EOF
$todo
EOF
}
keep() { local d; d=$(r "$1")
  if [ -e "$ORIG$1" ] || [ -L "$ORIG$1" ]; then return 0; fi
  grep -Fxq -- "$1" "$ADDED" && return 0
  if [ -e "$d" ] || [ -L "$d" ]; then mkdir -p "$(dirname "$ORIG$1")" && cp -pP "$d" "$ORIG$1"; else echo "$1" >> "$ADDED"; fi; }

echo "== 1b. the kernel collections"
# A Mac already on macOS 27 has the boot and system kernel collections an earlier kit made. When they are exactly the
# previous kit's (checked by checksum), this kit's are made from them here with bspatch and the two small deltas in
# kc/, checked against their pins, and placed in the Preboot volume and on the system volume; the ones that were in
# place are kept in the backup folder first. Collections that are not a kit's (made on this Mac) are left as they are.
# The NVIDIA auxiliary collection below is matched against the boot collection the next start will use.
KC_OLD_BOOT=4a49bffb32594d0d9287de38540dec71b6f679dbd3c3a06fb315077b624f9873; KC_NEW_BOOT=46ec762055a482d6d3c8414a06e861deb1600211893576a8e09b8d69b2b11c3f
KC_OLD_SYS=a1b532710fd64a90cb1a505f3b594f02fab9070c2a36274e98a051bb375a8301; KC_NEW_SYS=262c64047e9058e923a2a62e9d2361667a310ad3d7ca220595ad76269ad76434
KC_NEW_BOOTID=5CEE5ECFB3A482133CF6FA40BD3384EB; TARGET_BOOTID=""
# The boot collection the previous kit (Beta 7) placed. This kit's is that one with the Sandbox stand-in fix
# (kc/boot-spotlight.delta: its bulk check writes "allowed" for each item, so Spotlight returns results); the system
# collection and the boot collection's identity are the same, so a Beta 7 pair only needs that one delta.
KC_B7_BOOT=e8aadd4736a06f34b403ee256e419d673ba8d8b412e44c0fdb7df7f87acd55ca
# The pair an earlier beta left on a PC it set up. It gets this kit's pair too, through its own two deltas; without
# that the newer NVIDIA auxiliary collection below is never placed, and the drivers that load stay the old ones.
KC_B3_BOOT=de7681c1b13678bbc128db07b421f80be0a31d759bce33d9e8d79639a9457f0d; KC_B3_SYS=03dff057af0406eb98fb3ab5605afdfe92256491ee15fcebc85f1560bbf8c73e
sha256() { /usr/bin/shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'; }
if [ -z "$SYS" ]; then
  G=$(diskutil info / 2>/dev/null | awk -F': *' '/APFS Volume Group/{print $2}')
  PBK=/System/Volumes/Preboot/$G/boot/System/Library/KernelCollections; SKC=/System/Library/KernelCollections
  if [ -n "$G" ] && [ -f "$PBK/BootKernelExtensions.kc" ]; then
    cb=$(sha256 "$PBK/BootKernelExtensions.kc"); cs=$(sha256 "$PBK/SystemKernelExtensions.kc")
    if [ "$cb" = "$KC_NEW_BOOT" ]; then TARGET_BOOTID=$KC_NEW_BOOTID; say "kernel collections: already this kit's"
      # The pair must be the same in the Preboot volume and on the system volume. With this kit's pair in Preboot and
      # another one on the system volume, macOS 27 starts but loads nothing from the auxiliary collection: no display
      # driver and no Wi-Fi. The system volume's copy is made equal here.
      if [ "$cs" = "$KC_NEW_SYS" ] && [ -f "$SKC/BootKernelExtensions.kc" ] \
         && { [ "$(sha256 "$SKC/BootKernelExtensions.kc")" != "$KC_NEW_BOOT" ] || [ "$(sha256 "$SKC/SystemKernelExtensions.kc")" != "$KC_NEW_SYS" ]; }; then
        if [ "$MODE" != "--apply" ]; then echo "  would place this kit's kernel collections on the system volume too (it holds another pair)"
        else
          mount | grep -q ' on / (.*read-only' && { /sbin/mount -uw / 2>/dev/null || die "the system volume could not be made writable; nothing was changed"; }
          mkdir -p "$RUNBK/system" && cp -p "$SKC/BootKernelExtensions.kc" "$SKC/SystemKernelExtensions.kc" "$RUNBK/system/" && RUNBK_USED=1 \
            || die "could not keep the system volume's kernel collections; nothing was changed"
          for f in BootKernelExtensions.kc SystemKernelExtensions.kc; do
            cp "$PBK/$f" "$SKC/$f.nmnew" && cmp -s "$PBK/$f" "$SKC/$f.nmnew" && mv -f "$SKC/$f.nmnew" "$SKC/$f" \
              || { rm -f "$SKC/$f.nmnew"; cp -p "$RUNBK/system/"*.kc "$SKC/" 2>/dev/null; die "the kernel collections could not be placed on the system volume; the ones that were there are back"; }
          done
          say "kernel collections: the system volume now holds this kit's pair as well (the previous ones are kept in $RUNBK)"
        fi
      fi
    elif { [ "$cb" = "$KC_OLD_BOOT" ] && [ "$cs" = "$KC_OLD_SYS" ] && BD=boot-update.delta && SD=system-update.delta; } \
      || { [ "$cb" = "$KC_B3_BOOT" ] && [ "$cs" = "$KC_B3_SYS" ] && BD=boot-from-b3.delta && SD=system-from-b3.delta; } \
      || { [ "$cb" = "$KC_B7_BOOT" ] && [ "$cs" = "$KC_NEW_SYS" ] && BD="" && SD=""; }; then
      TARGET_BOOTID=$KC_NEW_BOOTID
      if [ "$MODE" != "--apply" ]; then echo "  would make this kit's boot and system kernel collections and place them"
      else
        KT=$(mktemp -d /private/var/tmp/nmkc.XXXXXX) || die "could not make a folder for the kernel collections"
        # an older pair is first brought to the Beta 7 one by its own deltas; then every pair gets the Spotlight fix
        { if [ -n "$BD" ]; then bspatch "$PBK/BootKernelExtensions.kc" "$KT/b7.kc" "$PKG/kc/$BD"; else cp "$PBK/BootKernelExtensions.kc" "$KT/b7.kc"; fi; } \
          && [ "$(sha256 "$KT/b7.kc")" = "$KC_B7_BOOT" ] \
          && bspatch "$KT/b7.kc" "$KT/boot.kc" "$PKG/kc/boot-spotlight.delta" && [ "$(sha256 "$KT/boot.kc")" = "$KC_NEW_BOOT" ] \
          && { if [ -n "$SD" ]; then bspatch "$PBK/SystemKernelExtensions.kc" "$KT/sys.kc" "$PKG/kc/$SD"; else cp "$PBK/SystemKernelExtensions.kc" "$KT/sys.kc"; fi; } \
          && [ "$(sha256 "$KT/sys.kc")" = "$KC_NEW_SYS" ] \
          || { rm -rf "$KT"; die "this kit's kernel collections could not be made from the ones in place; nothing was changed"; }
        mount | grep -q ' on / (.*read-only' && { /sbin/mount -uw / 2>/dev/null || { rm -rf "$KT"; die "the system volume could not be made writable; nothing was changed"; }; }
        mkdir -p "$RUNBK/preboot" "$RUNBK/system" && cp -p "$PBK/BootKernelExtensions.kc" "$PBK/SystemKernelExtensions.kc" "$RUNBK/preboot/" \
          && { [ ! -f "$SKC/BootKernelExtensions.kc" ] || cp -p "$SKC/BootKernelExtensions.kc" "$SKC/SystemKernelExtensions.kc" "$RUNBK/system/"; } && RUNBK_USED=1 \
          || { rm -rf "$KT"; die "could not keep the kernel collections in place; nothing was changed"; }
        kcput() { cp "$1" "$2.nmnew" && cmp -s "$1" "$2.nmnew" && mv -f "$2.nmnew" "$2" || { rm -f "$2.nmnew"; return 1; }; }
        kcput "$KT/boot.kc" "$PBK/BootKernelExtensions.kc" && kcput "$KT/sys.kc" "$PBK/SystemKernelExtensions.kc" \
          && { [ ! -f "$SKC/BootKernelExtensions.kc" ] || { kcput "$KT/boot.kc" "$SKC/BootKernelExtensions.kc" && kcput "$KT/sys.kc" "$SKC/SystemKernelExtensions.kc"; }; } \
          || { cp -p "$RUNBK/preboot/"*.kc "$PBK/" 2>/dev/null; [ -f "$RUNBK/system/BootKernelExtensions.kc" ] && cp -p "$RUNBK/system/"*.kc "$SKC/" 2>/dev/null; rm -rf "$KT"; die "the kernel collections could not be placed; the ones that were in place are back"; }
        rm -rf "$KT"; say "kernel collections: this kit's are placed (the previous ones are kept in $RUNBK)"
      fi
    else say "kernel collections: this Mac's are not a kit's (made on this Mac); left as they are"; fi
  fi
fi
echo "== 1c. the auxiliary kernel collection is one file for every package"
# This package's collection is made when the kit is built, so it cannot be linked again with another package's
# extensions in it. Installing it over a collection that holds them would drop them without a word: refused instead.
KCOTHERS=$(kc_installed_kexts "$DATA" driver)
if [ -n "$KCOTHERS" ] && grep -qE " $AUXKC\$" "$WMAN"; then
  die "this package's kernel collection holds only the NVIDIA drivers, and these extensions of other NullMoth packages are installed and would be dropped from it: $(printf '%s' "$KCOTHERS" | sed 's#.*/##' | tr '\n' ' '). Install this package first; the other packages link their extensions into the collection together with these"
fi
KCCLASH=$({ for k in "$FILES"/Library/Extensions/*.kext; do [ -d "$k" ] && printf '%s\n' "$k"; done
             if [ "$PICK" = legacy ]; then for k in "$LFILES"/Library/Extensions/*.kext; do [ -d "$k" ] && printf '%s\n' "$k"; done; fi
             printf '%s\n' "$KCOTHERS"; } | kc_clash_gate) \
  || die "two extensions define the same class, and the kernel would refuse the collection at start: $KCCLASH"
echo "== 2. the driver's files"
want=0; have=0; made=0; nsys=0; ndata=0; icon_change=0
# MEASURED on macOS 27.2: neither `cp -X` nor `ditto --noextattr --norsrc` drops com.apple.quarantine - the copy
# carries it (macOS applies it to the destination; only com.apple.provenance is left when it is removed). launchd
# refuses a job file that has it with error 155, and a kit unpacked from a downloaded archive has it on everything: a
# laptop reported every one of the kit's jobs refused that way, so the collection loader never ran and macOS 27 started
# with no driver at all. Removing the attribute is the only thing that works; do not "simplify" this back to cp -X.
unquarantine() { /usr/bin/xattr -d com.apple.quarantine "$1" 2>/dev/null; return 0; }
put() { local kind=$1 a=$2 md=$3 path=$4 d src current; d=$(r "$4"); src=$(srcof "$4")
  # the loader and its job are placed in step 2b (the kit's own names, re-signed with its entitlement), never by this loop:
  # a copy placed here and then re-signed would no longer match its MANIFEST checksum
  case "$path" in "$AUX_OLD_BIN_PATH"|"$AUX_OLD_JOB_PATH"|"$AUX_BIN_PATH"|"$AUX_JOB_PATH") return 0;; esac
  if [ "$path" = "$NVMTL_ALLOW" ] && [ -n "$ICON_LIST" ]; then
    if [ -L "$d" ]; then say "  kept NVMTL rules linked at $d"; return 0; fi
    if [ -f "$d" ]; then
      current=$(sum "$d") || die "could not read the NVMTL rules in $d"
      if [ "$current" != "$md" ] && [ "$current" != "$ICON_MD" ]; then
        say "  kept custom NVMTL rules in $d"
        return 0
      fi
    fi
    src=$ICON_LIST; md=$ICON_MD
    say "  NVMTL: allow Metal for iconservicesagent on the $ICON_GPU"
  fi
  want=$((want+1))
  [ -d "$d" ] && [ ! -L "$d" ] && die "$path is a folder on the macOS being set up; nothing was placed there"
  case "$kind" in
    F) if [ -f "$d" ] && [ ! -L "$d" ] && [ "$(sum "$d")" = "$md" ] && [ "$(stat -f '%Lp %u:%g' "$d")" = "$a 0:0" ]; then have=$((have+1)); return 0; fi;;
    L) if [ -L "$d" ] && [ "$(readlink "$d")" = "$a" ]; then have=$((have+1)); return 0; fi;;
    E) if [ -e "$d" ]; then have=$((have+1)); return 0; fi;;
  esac
  made=$((made+1)); case "$path" in /Library/*) ndata=$((ndata+1));; *) nsys=$((nsys+1));; esac
  if [ "$src" = "$ICON_LIST" ]; then icon_change=1; fi
  if [ "$path" = "$AUXKC" ] && [ -z "$SYS" ] && [ -f "$d" ]; then
    bk=${TARGET_BOOTID:-$(booted_kcid)}
    if [ -n "$bk" ] && [ "$(kc_bootid "$d")" = "$bk" ] && [ "$(kc_bootid "$src")" != "$bk" ]; then
      say "  kept: $d - the one in place matches the boot kernel collection this Mac started from and the kit's does not"
      made=$((made-1)); ndata=$((ndata-1)); have=$((have+1)); return 0
    fi
  fi
  if [ "$MODE" != "--apply" ]; then echo "  would place: $d"; return 0; fi
  parents "$path" || die "could not make the folder for $path"
  backup_current "$path" || die "could not keep a copy of $path before replacing it; nothing was placed there"
  keep "$path" || die "could not keep the original of $path; nothing was placed there"
  rm -f "$d.ggnew"
  # A file made immutable (schg/uchg, done to the aux collection so macOS 27 does not delete it at start-up) cannot be
  # replaced; the lock is lifted for the swap and put back on the new file.
  lock=""
  if [ "$kind" = F ] && [ -f "$d" ] && [ ! -L "$d" ]; then
    case ",$(ls -lO "$d" | awk '{print $5}')," in *,schg,*) lock=schg;; esac
    case ",$(ls -lO "$d" | awk '{print $5}')," in *,uchg,*) lock=${lock:+$lock,}uchg;; esac
    [ -z "$lock" ] || chflags noschg,nouchg "$d" || die "could not unlock $path to replace it; nothing was placed there"
  fi
  case "$kind" in
    F) cp -X "$src" "$d.ggnew" && chown root:wheel "$d.ggnew" && chmod "$a" "$d.ggnew" && unquarantine "$d.ggnew" \
       && mv -fh "$d.ggnew" "$d" || { rm -f "$d.ggnew"; [ -z "$lock" ] || chflags "$lock" "$d"; die "could not place $path"; }
       [ -z "$lock" ] || chflags "$lock" "$d" || die "placed $path but could not lock it again ($lock)";;
    L) ln -s "$a" "$d.ggnew" && chown -h root:wheel "$d.ggnew" && mv -fh "$d.ggnew" "$d" || { rm -f "$d.ggnew"; die "could not place the link $path"; };;
    E) : > "$d.ggnew" && chown root:wheel "$d.ggnew" && chmod "$a" "$d.ggnew" && mv -fh "$d.ggnew" "$d" || { rm -f "$d.ggnew"; die "could not make $path"; };;
  esac; }
walk put
say "driver files: $want listed, $have already current, $made $([ "$MODE" = "--apply" ] && echo placed || echo 'to place') ($nsys on the system volume, $ndata on the data volume)"
[ "$MODE" = "--apply" ] && [ "$RUNBK_USED" = 1 ] && say "BACKUP the files this install replaced are kept in $RUNBK"

echo "== 2a. the Maxwell/Pascal extensions an earlier install placed"
# With the standard collection, the five extensions of the Maxwell/Pascal one have no place in /Library/Extensions: those
# this package placed are removed (and an original they replaced is put back), so the folder matches the collection.
retired=0
if [ "$PICK" != legacy ] && [ -f "$ADDED" ]; then
  for k in $LEGKEXTS; do
    kd=/Library/Extensions/$k.kext
    grep -q "^$kd/" "$ADDED" || [ -e "$ORIG$kd" ] || continue
    if [ "$MODE" != "--apply" ]; then echo "  would remove $kd (placed by an earlier Maxwell/Pascal install)"; continue; fi
    grep "^$kd/" "$ADDED" | while IFS= read -r f; do rm -f "$(r "$f")"; done
    [ -d "$(r "$kd")" ] && find "$(r "$kd")" -depth -type d -empty -delete 2>/dev/null
    # an original file the kit's copy replaced goes back over it, file by file (the rest of that extension was never touched)
    if [ -e "$ORIG$kd" ]; then
      ( cd "$ORIG" && find ".$kd" \( -type f -o -type l \) -print ) | while IFS= read -r f; do f=${f#.}
        mkdir -p "$(dirname "$(r "$f")")" && cp -pP "$ORIG$f" "$(r "$f")" || exit 1; done && rm -rf "${ORIG:?}$kd" \
        || die "could not put the original files of $kd back; they are still in $ORIG$kd"
    fi
    grep -v "^$kd/" "$ADDED" > "$ADDED.new"; mv -f "$ADDED.new" "$ADDED" || die "could not update $ADDED"
    [ ! -f "$DIRS" ] || { grep -v "^$kd\(/\|\$\)" "$DIRS" > "$DIRS.new"; mv -f "$DIRS.new" "$DIRS"; } || die "could not update $DIRS"
    retired=$((retired+1)); say "  removed $kd (placed by an earlier Maxwell/Pascal install)"
  done
fi
[ "$retired" != 0 ] || [ "$MODE" != "--apply" ] || echo "  none"
if [ "$MODE" = "--apply" ]; then
  if [ "$PICK" = legacy ]; then : > "$LMARK" || die "could not record the Maxwell/Pascal choice in $LMARK"
    say "RECEIPT kernel collection: experimental Maxwell/Pascal (MANIFEST-legacy); --no-legacy-nvidia goes back to the standard one"
  else
    [ "$LEGREQ" != 0 ] || rm -f "$LMARK"
    say "RECEIPT kernel collection: standard (${PICK#standard: })"
  fi
fi

echo "== 2b. the auxiliary collection loader (the kit's own name: $AUX_LABEL)"
# The package carries the program at the old path (earlier kits) or at the kit's own path; step 1 never places either.
AUXSRC=$FILES$AUX_OLD_BIN_PATH; [ -f "$AUXSRC" ] || AUXSRC=$FILES$AUX_BIN_PATH
if [ "$MODE" != "--apply" ]; then
  [ -f "$AUXSRC" ] || die "the loader program is not in the package"
  echo "  would place $AUX_BIN_PATH and $AUX_JOB_PATH"; aux_retire_old "$SYS" 0
else
    [ -n "$SYS" ] || { mount | grep -q ' on / (.*read-only' && { /sbin/mount -uw / 2>/dev/null || die "the system volume could not be made writable; the loader was not placed"; }; }
    aux_place "$SYS" "$DATA" "$AUXSRC" || die "$AUX_ERR"
    say "  placed $AUX_BIN_PATH and $AUX_JOB_PATH"
    aux_retire_old "$SYS" 1
fi

echo "== 3. NVIDIAShared.bundle and nvmtl/air-opt are not part of this driver"
for n in "$SHARED" "$AIROPT"; do
  if [ -e "$(r "$n")" ]; then
    if [ "$MODE" != "--apply" ]; then echo "  would move the installed $n to the kept originals"
    elif [ -e "$ORIG$n" ]; then say "  $n is installed and one is already kept; the installed one is left alone"
    else mkdir -p "$(dirname "$ORIG$n")" && mv "$(r "$n")" "$ORIG$n" || die "could not move $n to the kept originals"
      say "  moved the installed $n to the kept originals"; fi
  else echo "  not installed: $n"; fi
done

echo "== 3b. saved icon images"
# Icons drawn by an earlier driver stay in two caches and keep showing after an update (seen with Safari, Maps and
# FaceTime in the Dock). Changing just the icon agent's Metal policy needs no global cache removal.
if [ "$MODE" = "--apply" ] && [ "$made" -gt "$icon_change" ]; then
  rm -rf "$DATA/Library/Caches/com.apple.iconservices.store"
  find "$DATA/private/var/folders" -maxdepth 4 -name com.apple.dock.iconcache -type f -delete 2>/dev/null
  say "  removed the saved icon images (rebuilt at the next start)"
else echo "  nothing to do"; fi

echo "== 3c. Local AI (only when asked for: --local-ai)"
if [ "$AI" = 1 ]; then ai_stage || say "  the driver install goes on without Local AI"
elif [ -f "$PKG/ai_install.sh" ]; then echo "  not asked for; this package carries it (--local-ai stages it)"
else echo "  not asked for"; fi

echo "== 4. not done by this script"
echo "  NVRM.kext is injected by the boot loader (1401 builds that); the interpreter and routes come from install-system.sh"
echo "  the auxiliary kernel collection is placed as built, not rebuilt: it is only known to load on the machine it was built on"
if [ "$MODE" = "--apply" ]; then say "installed; restart to finish"; else echo "dry run finished; nothing was changed. Run again with --apply to install."; fi

