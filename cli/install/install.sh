#!/bin/sh
# Installs emsh, EnvMap's Privileged Access command line, from the portal at
# @@BASE@@ -- the copy built for that portal's release (@@VERSION@@).
#
#   curl -fsSL @@BASE@@/cli/install.sh | sh
#
# It downloads the archive for this computer, checks it against the portal's
# SHA256SUMS, and puts `emsh` in /usr/local/bin when that is writable (or
# with sudo, when it asks), otherwise in ~/.local/bin. Nothing else is
# changed. Settings:
#
#   EMSH_INSTALL_DIR=/somewhere     install there instead
#   EMSH_CA=/path/to/ca.pem         the CA that signed the portal's certificate
#   EMSH_NO_SUDO=1                  never ask for sudo
set -eu

BASE="@@BASE@@"
VERSION="@@VERSION@@"

say() { printf '%s\n' "$*" >&2; }
die() { say "emsh install: $*"; exit 1; }

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) die "this script is for Linux and macOS; on Windows run: irm $BASE/cli/install.ps1 | iex" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) die "emsh is built for x86-64 and ARM64; this machine is $(uname -m)" ;;
esac
# A Mac running this shell under Rosetta still wants the native build.
if [ "$os" = darwin ] && [ "$arch" = amd64 ] && [ "$(sysctl -in sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
  arch=arm64
fi

name="emsh_${VERSION}_${os}_${arch}.tar.gz"

fetch() { # url file
  if command -v curl >/dev/null 2>&1; then
    if [ -n "${EMSH_CA:-}" ]; then
      curl -fsSL --proto '=https,http' --cacert "$EMSH_CA" -o "$2" "$1"
    else
      curl -fsSL --proto '=https,http' -o "$2" "$1"
    fi
  elif command -v wget >/dev/null 2>&1; then
    if [ -n "${EMSH_CA:-}" ]; then
      wget -q --ca-certificate="$EMSH_CA" -O "$2" "$1"
    else
      wget -q -O "$2" "$1"
    fi
  else
    die "needs curl or wget"
  fi
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
  elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 "$1" | sed 's/.*= //'
  else die "needs sha256sum, shasum or openssl to check the download"
  fi
}

tmp="$(mktemp -d 2>/dev/null || mktemp -d -t emsh)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading emsh $VERSION for $os/$arch from $BASE"
fetch "$BASE/cli/download/$name" "$tmp/$name" || die "could not download $name — does this portal carry the command line? (Privileged Access → Command line)"
fetch "$BASE/cli/download/SHA256SUMS" "$tmp/SHA256SUMS" || die "could not download the checksums"

want="$(awk -v n="$name" '$2 == n { print $1 }' "$tmp/SHA256SUMS")"
[ -n "$want" ] || die "the portal's checksums do not list $name"
got="$(sha256 "$tmp/$name")"
[ "$got" = "$want" ] || die "the download does not match the portal's checksum (got $got, expected $want) — nothing was installed"

tar -xzf "$tmp/$name" -C "$tmp" emsh || die "could not unpack $name"
chmod 0755 "$tmp/emsh"
"$tmp/emsh" version >/dev/null 2>&1 || die "the downloaded emsh does not run on this machine"

dir="${EMSH_INSTALL_DIR:-}"
use_sudo=""
if [ -z "$dir" ]; then
  if [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
    dir=/usr/local/bin
  elif [ -z "${EMSH_NO_SUDO:-}" ] && command -v sudo >/dev/null 2>&1 && [ -t 2 ] && [ -r /dev/tty ]; then
    dir=/usr/local/bin
    use_sudo=sudo
    say "Installing into /usr/local/bin needs sudo (EMSH_INSTALL_DIR=~/.local/bin avoids it)."
  else
    dir="$HOME/.local/bin"
  fi
fi

if [ -n "$use_sudo" ]; then
  sudo mkdir -p "$dir" </dev/tty
  sudo install -m 0755 "$tmp/emsh" "$dir/emsh" </dev/tty
else
  mkdir -p "$dir"
  # copied beside and renamed over, so a running emsh is never half-replaced
  cp "$tmp/emsh" "$dir/.emsh.new" && chmod 0755 "$dir/.emsh.new" && mv -f "$dir/.emsh.new" "$dir/emsh"
fi

say "emsh $VERSION is installed: $dir/emsh"
case ":$PATH:" in
  *":$dir:"*) ;;
  *) say "Add $dir to your PATH, for example:  echo 'export PATH=\"$dir:\$PATH\"' >> ~/.profile" ;;
esac
say ""
say "Next:  emsh login $BASE"
