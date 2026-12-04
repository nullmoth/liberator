#!/bin/bash
# Run once per start of macOS 27 by its launch job. Keeps Spotlight's index on this system's data volume one that
# macOS 27 made itself.
# Why: when the Mac starts its earlier macOS with macOS 27's volumes present, that system's Spotlight builds or
# rewrites an index there in its own format. macOS 27 then keeps that index, reports indexing as enabled, adds
# nothing to it, and every search comes back empty. An index whose configuration was created by another version
# is moved aside (the previous one moved aside is removed), and Spotlight builds a fresh one.
set -u
V=${NM_SPOTLIGHT_DIR:-/System/Volumes/Data/.Spotlight-V100}
LOG=${NM_SPOTLIGHT_LOG:-/var/log/nullmoth-spotlight.log}
JOB=${NM_MDS_JOB:-/System/Library/LaunchDaemons/com.apple.metadata.mds.plist}
say() { echo "$(date '+%F %T') $*" >> "$LOG"; }
OS=$(/usr/bin/sw_vers -productVersion 2>/dev/null); MAJOR=${OS%%.*}
[ -n "$MAJOR" ] || { say "no system version read; nothing done"; exit 0; }
[ -f "$V/VolumeConfiguration.plist" ] || exit 0
MADE=$(/usr/libexec/PlistBuddy -c 'Print :ConfigurationCreationVersion' "$V/VolumeConfiguration.plist" 2>/dev/null)
case "$MADE" in
  "Version $MAJOR."*) exit 0 ;;
  "") say "the index configuration has no creation version; left as it is"; exit 0 ;;
esac
say "the index was made by \"$MADE\", this is macOS $OS: building a fresh one"
/bin/launchctl bootout system "$JOB" 2>/dev/null
/bin/rm -rf "$V.other"
/bin/mv "$V" "$V.other" || say "could not move the old index aside"
/bin/launchctl bootstrap system "$JOB" 2>/dev/null || say "Spotlight did not start again from $JOB"
[ -z "${NM_SPOTLIGHT_DIR:-}" ] && /usr/bin/mdutil -i on / >/dev/null 2>&1
say "Spotlight restarted with a fresh index"
exit 0
