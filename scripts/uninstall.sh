#!/bin/sh
set -eu

err() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

main() {
  [ "$#" -eq 0 ] || err "Usage: INSTALL_DIR=/path/to/bin sh scripts/uninstall.sh"

  if [ "${INSTALL_DIR+x}" = x ]; then
    [ -n "$INSTALL_DIR" ] || err "INSTALL_DIR is empty"
    set -- "$INSTALL_DIR"
  else
    set -- /usr/local/bin
    if [ -n "${HOME:-}" ]; then
      set -- "$@" "$HOME/.local/bin"
    fi
  fi

  target=
  for dir in "$@"; do
    case "$dir" in
      /*) ;;
      *) dir="./$dir" ;;
    esac
    candidate="$dir/action-firewall"
    if [ -e "$candidate" ] || [ -L "$candidate" ]; then
      [ -z "$target" ] || err "Found both $target and $candidate. Set INSTALL_DIR to select one."
      target="$candidate"
    fi
  done

  if [ -z "$target" ]; then
    printf '%s\n' "No action-firewall found in the selected directories. For a custom install, set INSTALL_DIR."
    return 0
  fi

  [ ! -L "$target" ] && [ -f "$target" ] && [ -x "$target" ] ||
    err "Refusing to remove $target. Expected a regular executable, not a symlink."

  # Check the Go build info without executing the file or requiring Go.
  marker="$(printf 'path\taction-firewall/cmd/action-firewall$')"
  LC_ALL=C grep -aq "$marker" "$target" ||
    err "Cannot identify $target as Action Firewall. No files removed."

  rm -f "$target" || err "Could not remove $target. Check the directory permissions."
  printf 'Removed %s\n' "$target"
}

main "$@"
