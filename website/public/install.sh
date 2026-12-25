#!/bin/sh
# Installs Heawood on macOS or Linux:
#
#   curl -fsSL https://www.heawoodhq.com/install.sh | sh
#
# It downloads the latest release from GitHub, checks it against the release's
# checksums, and puts one file, heawood, in ~/.local/bin. It never uses sudo.
#
#   HEAWOOD_VERSION=0.1.0       install this version instead of the latest
#   HEAWOOD_INSTALL_DIR=/path   install to this folder instead
set -eu

say() { printf '%s\n' "$*"; }
fail() { printf 'heawood: %s\n' "$*" >&2; exit 1; }

fetch() {
  # HTTPS only, redirects included.
  if command -v curl >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    fail "this needs curl or wget."
  fi
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d ' ' -f 1
  else
    fail "this needs sha256sum or shasum, to check the download."
  fi
}

main() {
  case "$(uname -s)" in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    *) fail "this script installs on macOS and Linux. For Windows, see https://github.com/heawoodhq/heawood/releases" ;;
  esac
  case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    arm64 | aarch64) arch=arm64 ;;
    *) fail "there is no build for $(uname -m). To build from source, see https://www.heawoodhq.com/docs/installation" ;;
  esac
  # A terminal under Rosetta says x86_64 on an Apple silicon Mac.
  if [ "$os" = darwin ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
    arch=arm64
  fi

  releases="https://github.com/heawoodhq/heawood/releases"
  version="${HEAWOOD_VERSION:-}"
  if [ -n "$version" ]; then
    from="$releases/download/v${version#v}"
  else
    from="$releases/latest/download"
  fi
  file="heawood_${os}_${arch}.tar.gz"

  if [ -n "${HEAWOOD_INSTALL_DIR:-}" ]; then
    dir="$HEAWOOD_INSTALL_DIR"
  else
    [ -n "${HOME:-}" ] || fail "HOME isn't set. Set HEAWOOD_INSTALL_DIR to the folder to install to."
    dir="$HOME/.local/bin"
  fi

  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM

  say "Downloading Heawood${version:+ ${version#v}} for $os $arch"
  fetch "$from/checksums.txt" "$tmp/checksums.txt" || fail "couldn't download $from/checksums.txt"
  fetch "$from/$file" "$tmp/$file" || fail "couldn't download $from/$file"

  want="$(awk -v f="$file" '$2 == f { print $1 }' "$tmp/checksums.txt")"
  [ -n "$want" ] || fail "the release has no checksum for $file. Nothing was installed."
  [ "$(sha256 "$tmp/$file")" = "$want" ] || fail "the download doesn't match its checksum. Nothing was installed."

  tar -xzf "$tmp/$file" -C "$tmp" heawood
  chmod 755 "$tmp/heawood"
  installed="$("$tmp/heawood" version)" || fail "the download doesn't run on this machine. Nothing was installed."

  mkdir -p "$dir" 2>/dev/null && [ -w "$dir" ] || fail "can't write to $dir. Set HEAWOOD_INSTALL_DIR to a folder you can write to."
  # Moving within a folder replaces a running program safely.
  cp "$tmp/heawood" "$dir/.heawood.new"
  mv -f "$dir/.heawood.new" "$dir/heawood"
  say "Installed $installed to $dir/heawood"

  found="$(command -v heawood 2>/dev/null || true)"
  case ":$PATH:" in
    *":$dir:"*)
      if [ -n "$found" ] && [ "$found" != "$dir/heawood" ]; then
        say ""
        say "Another heawood comes first on your PATH: $found"
      fi
      ;;
    *)
      say ""
      say "$dir isn't on your PATH. Add this line to your shell's startup file (such as ~/.zshrc or ~/.bashrc):"
      say "  export PATH=\"$dir:\$PATH\""
      ;;
  esac
  say ""
  say "To start, read an account: heawood sync --profile my-profile"
}

# The last line, so that a download cut short runs nothing.
main
