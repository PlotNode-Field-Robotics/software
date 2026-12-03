# shellcheck shell=bash
# Helpers for setup-macos-user.sh (sourced; root runs them). Kept apart so the
# path checks can be tested on Linux with planted symlinks and hard links
# (crates/courier/src/identity.rs tests), without dscl or launchctl.
#
# Rules (N-2): never follow a symlink, copy bytes instead of moving inodes,
# refuse a source with more than one hard link, refuse anything at a target
# that this run did not create.

die() { echo "setup: $*" >&2; exit 1; }
say() { echo "setup: $*"; }

# File link count and inode, without following a symlink (macOS and Linux).
_stat() { # format-letter path
  if [ "$(uname -s)" = Darwin ]; then
    case "$1" in l) stat -f %l "$2" ;; i) stat -f %i "$2" ;; u) stat -f %u "$2" ;; esac
  else
    case "$1" in l) stat -c %h "$2" ;; i) stat -c %i "$2" ;; u) stat -c %u "$2" ;; esac
  fi
}

# No component of PATH (from / down) may be a symlink.
no_symlink_on_path() { # path
  local p="" part rest="${1#/}"
  [ "${1#/}" != "$1" ] || die "$1 is not an absolute path"
  while [ -n "$rest" ]; do
    part="${rest%%/*}"
    [ "$part" = "$rest" ] && rest="" || rest="${rest#*/}"
    [ -n "$part" ] || continue
    p="$p/$part"
    [ ! -L "$p" ] || die "$p is a symbolic link; refusing"
  done
}

# A source file the setup may copy: a plain file, no symlink anywhere on its
# path, exactly one link, owned by uid OWNER_UID.
check_source_file() { # path owner_uid
  no_symlink_on_path "$1"
  [ -f "$1" ] || die "$1 is missing or not a plain file"
  [ "$(_stat l "$1")" = 1 ] || die "$1 has more than one hard link; refusing"
  [ "$(_stat u "$1")" = "$2" ] || die "$1 is not owned by the user who ran sudo"
}

# Copy the bytes of SRC to a NEW file DST (owner OWNER, group GROUP, mode
# MODE), then remove SRC. The copy goes through a root-only staging folder:
# `cp -P` never follows a symlink, and the inode and link count of SRC are
# checked again after the copy, so a swap during the copy is refused.
copy_private() { # src dst owner group mode owner_uid
  local src="$1" dst="$2" stage ino
  [ ! -e "$dst" ] && [ ! -L "$dst" ] || die "$dst already exists; refusing to replace it"
  check_source_file "$src" "$6"
  ino="$(_stat i "$src")"
  stage="$(mktemp -d)"
  chmod 0700 "$stage"
  cp -P "$src" "$stage/f"
  if [ -L "$stage/f" ] || [ ! -f "$stage/f" ] \
     || [ "$(_stat i "$src")" != "$ino" ] || [ "$(_stat l "$src")" != 1 ] || [ -L "$src" ]; then
    rm -rf "$stage"
    die "$src changed while it was copied; refusing"
  fi
  install -o "$3" -g "$4" -m "$5" "$stage/f" "$dst"
  rm -rf "$stage"
  rm -f "$src"
}

# Create a NEW directory (fails if anything exists there), then set owner,
# group and mode without following links.
new_dir() { # path owner group mode
  no_symlink_on_path "$(dirname "$1")"
  [ ! -e "$1" ] && [ ! -L "$1" ] || die "$1 already exists; refusing (run the teardown first)"
  mkdir -m 0700 "$1"
  chown "$2:$3" "$1"
  chmod "$4" "$1"
}
