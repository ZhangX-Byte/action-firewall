#!/bin/sh
set -eu

REPO="ZhangX-Byte/action-firewall"
RELEASE_BASE_URL="${RELEASE_BASE_URL:-https://github.com/${REPO}/releases/download}"
VERSION="${VERSION:-}"
USER_INSTALL_DIR="${INSTALL_DIR:-}"

say() {
  printf '%s\n' "$*"
}

err() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    err "required command not found: $1"
  fi
}

detect_os() {
  raw_os="$(uname -s 2>/dev/null || printf 'unknown')"
  case "$raw_os" in
    Darwin) printf 'darwin' ;;
    Linux)  printf 'linux' ;;
    *)      err "unsupported operating system: ${raw_os} (supported: macOS, Linux)" ;;
  esac
}

detect_arch() {
  raw_arch="$(uname -m 2>/dev/null || printf 'unknown')"
  case "$raw_arch" in
    x86_64|amd64)  printf 'amd64' ;;
    arm64|aarch64) printf 'arm64' ;;
    *)             err "unsupported architecture: ${raw_arch} (supported: amd64, arm64)" ;;
  esac
}

validate_semver_tag() {
  tag="$1"
  if ! printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z-]+)*)?$'; then
    err "invalid release version tag: ${tag} (expected SemVer such as v0.2.1 or v0.2.1-rc.1)"
  fi
}

resolve_latest_version() {
  need_cmd curl
  latest_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")" || \
    err "failed to resolve latest release tag from GitHub"
  trimmed_url="$latest_url"
  while [ "${trimmed_url%/}" != "$trimmed_url" ]; do
    trimmed_url="${trimmed_url%/}"
  done
  tag="${trimmed_url##*/}"
  validate_semver_tag "$tag"
  printf '%s' "$tag"
}

compute_sha256() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    err "neither sha256sum nor shasum is available for SHA-256 verification"
  fi
}

is_writable_dir() {
  dir="$1"
  if [ -d "$dir" ] && [ -w "$dir" ]; then
    return 0
  fi
  if [ ! -e "$dir" ] && mkdir -p "$dir" 2>/dev/null && [ -w "$dir" ]; then
    return 0
  fi
  return 1
}

pick_install_dir() {
  preferred_dir="/usr/local/bin"
  preferred_label="/usr/local/bin"
  if [ -n "$USER_INSTALL_DIR" ]; then
    preferred_dir="$USER_INSTALL_DIR"
    preferred_label="INSTALL_DIR (${USER_INSTALL_DIR})"
  fi

  if is_writable_dir "$preferred_dir"; then
    printf '%s' "$preferred_dir"
    return
  fi

  if [ -z "${HOME:-}" ]; then
    err "${preferred_label} is not writable and HOME is unset; please set a writable INSTALL_DIR"
  fi
  fallback_dir="${HOME}/.local/bin"
  if ! is_writable_dir "$fallback_dir"; then
    err "failed to create writable fallback install directory: ${fallback_dir}"
  fi
  say "Note: ${preferred_label} is not writable; falling back to ${fallback_dir}" >&2
  printf '%s' "$fallback_dir"
}

main() {
  need_cmd curl
  need_cmd tar
  need_cmd awk
  need_cmd grep

  os="$(detect_os)"
  arch="$(detect_arch)"

  if [ -z "$VERSION" ]; then
    VERSION="$(resolve_latest_version)"
  else
    case "$VERSION" in
      v*) ;;
      *)  VERSION="v${VERSION}" ;;
    esac
    validate_semver_tag "$VERSION"
  fi

  archive="action-firewall_${VERSION}_${os}_${arch}.tar.gz"
  archive_url="${RELEASE_BASE_URL}/${VERSION}/${archive}"
  checksums_url="${RELEASE_BASE_URL}/${VERSION}/checksums.txt"

  tmpdir="$(mktemp -d)"
  cleanup() {
    rm -rf "$tmpdir"
  }
  trap cleanup EXIT HUP INT TERM

  say "Downloading Action Firewall ${VERSION} (${os}/${arch})..."
  curl -fsSL "$archive_url" -o "${tmpdir}/${archive}" || err "failed to download ${archive_url}"
  curl -fsSL "$checksums_url" -o "${tmpdir}/checksums.txt" || err "failed to download ${checksums_url}"

  expected_sum="$(awk -v name="$archive" '$2 == name || $2 == "*" name { print $1; exit }' "${tmpdir}/checksums.txt")"
  if [ -z "$expected_sum" ]; then
    err "checksum entry not found for ${archive} in checksums.txt"
  fi

  actual_sum="$(compute_sha256 "${tmpdir}/${archive}")"
  if [ "$actual_sum" != "$expected_sum" ]; then
    err "SHA-256 mismatch for ${archive}: expected ${expected_sum}, got ${actual_sum}"
  fi
  say "Verified SHA-256 checksum."

  extract_dir="${tmpdir}/extract"
  mkdir -p "$extract_dir"
  tar -xzf "${tmpdir}/${archive}" -C "$extract_dir"

  if [ ! -f "${extract_dir}/action-firewall" ]; then
    err "archive did not contain action-firewall binary"
  fi

  install_dir="$(pick_install_dir)"
  target="${install_dir}/action-firewall"
  tmp_bin="${install_dir}/.action-firewall.tmp.$$"
  cp "${extract_dir}/action-firewall" "$tmp_bin"
  chmod 0755 "$tmp_bin"
  mv "$tmp_bin" "$target"

  say "Installed to ${target}"
  "$target" version

  case ":${PATH:-}:" in
    *":${install_dir}:"*) ;;
    *)
      say ""
      say "Add ${install_dir} to your PATH to run action-firewall directly:"
      say "  export PATH=\"${install_dir}:\$PATH\""
      ;;
  esac

  say ""
  say "Start the zero-dependency local trial (no Docker or MySQL required):"
  say "  action-firewall demo"
}

main "$@"
