#!/bin/bash
# One-time setup of the COURIER's own macOS user (C-2). Run with sudo from a
# clone of the repository: `sudo tools/courier/setup-macos-user.sh`.
#
# Shell, not Rust: it only drives macOS admin tools (dscl, dseditgroup,
# install, launchctl) once, as root. The courier itself checks every owner
# and mode this script sets, and refuses to run when one is wrong.
#
# It runs as root over files the agents (running as you) can touch, so
# (N-2): it never follows a symlink, it copies bytes instead of moving files,
# it refuses sources with more than one hard link, and it refuses anything
# already at a place it creates. It never prints the private identifier list
# or the bot's token. It stops at the first error. Undo: "Teardown" in
# tools/courier/README.md.
set -euo pipefail
# Fixed PATH: macOS keeps chown, dseditgroup and friends in /usr/sbin.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077

HERE="$(cd "$(dirname "$0")" && pwd -P)"
# shellcheck source=tools/courier/setup-lib.sh
. "$HERE/setup-lib.sh"

U=courier
H=/private/var/courier
SHARED=/Users/Shared/grid-courier
AGENTS=grid-agents
BIN=/opt/grid/bin/courier
LABEL=org.plotnode.grid.courier
PLIST="/Library/LaunchDaemons/$LABEL.plist"
STAFF=staff

[ "$(uname -s)" = Darwin ] || die "macOS only"
[ "$(id -u)" = 0 ] || die "run it with sudo"
OWNER="${SUDO_USER:-}"
[ -n "$OWNER" ] && [ "$OWNER" != root ] || die "run it with sudo from your own account"
OWNER_UID="$(id -u "$OWNER")"
OWNER_HOME="$(dscl . -read "/Users/$OWNER" NFSHomeDirectory | awk '{print $2}')"
[ -d "$OWNER_HOME" ] || die "cannot find your home folder"

# The courier binary: installed root-owned from the attested build (README),
# in folders nobody else can write.
for p in /opt /opt/grid /opt/grid/bin "$BIN"; do
  [ ! -L "$p" ] || die "$p is a symbolic link"
  [ -e "$p" ] || die "$p is missing: install the attested build first (README, Install)"
  [ "$(stat -f %Su "$p")" = root ] || die "$p is not owned by root"
  case "$(stat -f %Sp "$p")" in
    ?????w????|????????w?) die "$p is writable by group or others" ;;
  esac
done

# 1. The hidden user: no login shell, no password.
if dscl . -read "/Users/$U" UniqueID >/dev/null 2>&1; then
  die "user $U already exists (run the teardown first)"
fi
uid=""
used="$(dscl . -list /Users UniqueID | awk '{print $2}')"
for n in $(seq 401 499); do
  if ! grep -qx "$n" <<<"$used"; then uid="$n"; break; fi
done
[ -n "$uid" ] || die "no free uid between 401 and 499"
dscl . -create "/Users/$U"
dscl . -create "/Users/$U" UserShell /usr/bin/false
dscl . -create "/Users/$U" RealName "GRID courier"
dscl . -create "/Users/$U" UniqueID "$uid"
dscl . -create "/Users/$U" PrimaryGroupID 20
dscl . -create "/Users/$U" NFSHomeDirectory "$H"
dscl . -create "/Users/$U" IsHidden 1
dscl . -create "/Users/$U" Password '*'
say "created hidden user $U (uid $uid)"

# The group that may drop requests (N-11): you only.
if ! dseditgroup -o read "$AGENTS" >/dev/null 2>&1; then
  dseditgroup -o create -r "GRID agents (courier inbox)" "$AGENTS"
fi
dseditgroup -o edit -a "$OWNER" -t user "$AGENTS"

new_dir "$H" "$U" "$STAFF" 0700
for d in .config .config/grid .local .local/share .local/share/grid .local/share/grid/courier; do
  new_dir "$H/$d" "$U" "$STAFF" 0700
done

# 2. Copy the private list and the bot's gh login out of your home, then
# remove your copies. Copies only: nothing of yours is moved or re-owned.
copy_private "$OWNER_HOME/.config/grid/private-identifiers.txt" \
  "$H/.config/grid/private-identifiers.txt" "$U" "$STAFF" 0600 "$OWNER_UID"
say "copied the private list to the courier user"

GH_SRC="$OWNER_HOME/.config/gh-grid-bot"
GH_DST="$H/.config/gh-grid-bot"
no_symlink_on_path "$GH_SRC"
[ -d "$GH_SRC" ] || die "$GH_SRC is missing (log the bot in first, README)"
new_dir "$GH_DST" "$U" "$STAFF" 0700
for f in hosts.yml config.yml; do
  if [ -e "$GH_SRC/$f" ] || [ -L "$GH_SRC/$f" ]; then
    copy_private "$GH_SRC/$f" "$GH_DST/$f" "$U" "$STAFF" 0600 "$OWNER_UID"
  fi
done
[ -f "$GH_DST/hosts.yml" ] || say "warning: no hosts.yml; log the bot in with --insecure-storage (README)"
say "copied the bot's gh login to the courier user"

# An existing published.log (and its anchor) from the stage-0 setup.
OLD="$OWNER_HOME/.local/share/grid/courier"
NEW="$H/.local/share/grid/courier"
if [ -e "$OLD/published.log" ] || [ -L "$OLD/published.log" ]; then
  for f in published.log published.head; do
    if [ -e "$OLD/$f" ] || [ -L "$OLD/$f" ]; then
      no_symlink_on_path "$OLD/$f"
      chflags -h nouappend "$OLD/$f"
      copy_private "$OLD/$f" "$NEW/$f" "$U" "$STAFF" 0600 "$OWNER_UID"
    fi
  done
  chflags -h uappend "$NEW/published.log"
  say "copied published.log to the courier user"
fi

# 3. The shared folder: created by this run only. Inbox add-only for the
# grid-agents group; status.txt readable.
new_dir "$SHARED" "$U" "$STAFF" 0755
new_dir "$SHARED/inbox" "$U" "$AGENTS" 1730
install -o "$U" -g "$STAFF" -m 0644 /dev/null "$SHARED/status.txt"

# 4. launchd: `courier run` as the courier user every 5 minutes.
[ ! -e "$PLIST" ] && [ ! -L "$PLIST" ] || die "$PLIST already exists (run the teardown first)"
cat > "$PLIST" <<PLIST_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array><string>$BIN</string><string>run</string></array>
  <key>UserName</key><string>$U</string>
  <key>GroupName</key><string>$STAFF</string>
  <key>EnvironmentVariables</key>
  <dict><key>HOME</key><string>$H</string></dict>
  <key>WorkingDirectory</key><string>$H</string>
  <key>StartInterval</key><integer>300</integer>
  <key>RunAtLoad</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>Umask</key><integer>63</integer>
  <key>StandardOutPath</key><string>$NEW/launchd.log</string>
  <key>StandardErrorPath</key><string>$NEW/launchd.log</string>
</dict>
</plist>
PLIST_EOF
chown -h root:wheel "$PLIST"
chmod -h 0644 "$PLIST"
plutil -lint "$PLIST" >/dev/null || die "the launchd job is not a valid plist"
launchctl bootstrap system "$PLIST"
say "installed and started launchd job $LABEL"

say "done. Log out and in again so your user joins $AGENTS. Check: sudo -u $U $BIN verify-log"
