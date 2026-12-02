#!/bin/bash
# One-time setup of the COURIER's own macOS user (C-2). Run with sudo from a
# clone of the repository: `sudo tools/courier/setup-macos-user.sh`.
#
# Shell, not Rust: it only drives macOS admin tools (dscl, install, chown,
# chflags, launchctl) once, as root. The courier itself checks every owner and
# mode this script sets, and refuses to run when one is wrong.
#
# It never prints the private identifier list or the bot's token: files are
# moved, never read. It stops at the first error, and keeps whatever it finds
# already in place. Undo: "Teardown" in tools/courier/README.md.
set -euo pipefail

U=courier
H=/private/var/courier
SHARED=/Users/Shared/grid-courier
BIN=/opt/grid/bin/courier
LABEL=org.plotnode.grid.courier
PLIST=/Library/LaunchDaemons/$LABEL.plist
STAFF=staff

die() { echo "setup: $*" >&2; exit 1; }
say() { echo "setup: $*"; }

[ "$(uname -s)" = Darwin ] || die "macOS only"
[ "$(id -u)" = 0 ] || die "run it with sudo"
OWNER=${SUDO_USER:-}
[ -n "$OWNER" ] && [ "$OWNER" != root ] || die "run it with sudo from your own account"
OWNER_HOME=$(dscl . -read "/Users/$OWNER" NFSHomeDirectory | awk '{print $2}')
[ -d "$OWNER_HOME" ] || die "cannot find your home folder"

# The courier binary: installed root-owned from the attested build (README).
[ -x "$BIN" ] || die "$BIN is missing: install the attested build first (README, Install)"
[ "$(stat -f %Su "$BIN")" = root ] || die "$BIN is not owned by root"

# 1. The hidden user: no login shell, no password.
if dscl . -read "/Users/$U" UniqueID >/dev/null 2>&1; then
  say "user $U exists; keeping it"
else
  uid=""
  used=$(dscl . -list /Users UniqueID | awk '{print $2}')
  for n in $(seq 401 499); do
    if ! grep -qx "$n" <<<"$used"; then uid=$n; break; fi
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
fi
for d in "$H" "$H/.config" "$H/.config/grid" "$H/.local" "$H/.local/share" \
         "$H/.local/share/grid" "$H/.local/share/grid/courier"; do
  install -d -o "$U" -g "$STAFF" -m 0700 "$d"
done

# 2. Move the private list and the bot's gh login out of your home.
move_file() { # src dst
  if [ -e "$2" ]; then say "$2 exists; keeping it"; return; fi
  [ -f "$1" ] && [ ! -L "$1" ] || die "$1 is missing (or not a plain file)"
  mv "$1" "$2"
  chown "$U:$STAFF" "$2"
  chmod 0600 "$2"
  say "moved $(basename "$2") to the courier user"
}
move_file "$OWNER_HOME/.config/grid/private-identifiers.txt" "$H/.config/grid/private-identifiers.txt"

GH_SRC="$OWNER_HOME/.config/gh-grid-bot"
GH_DST="$H/.config/gh-grid-bot"
if [ -e "$GH_DST" ]; then
  say "$GH_DST exists; keeping it"
else
  [ -d "$GH_SRC" ] && [ ! -L "$GH_SRC" ] || die "$GH_SRC is missing (log the bot in first, README)"
  mv "$GH_SRC" "$GH_DST"
  chown -R "$U:$STAFF" "$GH_DST"
  find "$GH_DST" -type d -exec chmod 0700 {} +
  find "$GH_DST" -type f -exec chmod 0600 {} +
  say "moved the bot's gh login to the courier user"
fi
[ -f "$GH_DST/hosts.yml" ] || say "warning: $GH_DST/hosts.yml is missing; log the bot in with --insecure-storage (README)"

# An existing published.log (and its anchor) from the stage-0 setup.
OLD="$OWNER_HOME/.local/share/grid/courier"
NEW="$H/.local/share/grid/courier"
if [ -f "$OLD/published.log" ] && [ ! -e "$NEW/published.log" ]; then
  chflags nouappend "$OLD/published.log"
  for f in published.log published.head; do
    if [ -f "$OLD/$f" ]; then
      mv "$OLD/$f" "$NEW/$f"
      chown "$U:$STAFF" "$NEW/$f"
      chmod 0600 "$NEW/$f"
    fi
  done
  chflags uappend "$NEW/published.log"
  say "moved published.log to the courier user"
fi

# 3. The shared inbox (add-only for group staff) and the status file.
install -d -o "$U" -g "$STAFF" -m 0755 "$SHARED"
install -d -o "$U" -g "$STAFF" -m 1730 "$SHARED/inbox"
if [ ! -e "$SHARED/status.txt" ]; then
  install -o "$U" -g "$STAFF" -m 0644 /dev/null "$SHARED/status.txt"
fi

# 4. launchd: `courier run` as the courier user every 5 minutes.
if [ -e "$PLIST" ]; then
  say "$PLIST exists; keeping it"
else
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
  chown root:wheel "$PLIST"
  chmod 0644 "$PLIST"
  plutil -lint "$PLIST" >/dev/null || die "the launchd job is not a valid plist"
  launchctl bootstrap system "$PLIST"
  say "installed and started launchd job $LABEL"
fi

say "done. Check: sudo -u $U $BIN verify-log; cat $SHARED/status.txt"
