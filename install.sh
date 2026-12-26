#!/bin/sh
# Installs Ruvrel on Linux, macOS and Android (Termux).
#   curl -fsSL https://raw.githubusercontent.com/ruvrel/ruvrel/main/install.sh | sh
# It downloads one file, compares its SHA-256 sum, and puts it in one folder.
# RUVREL_DIR chooses another folder.
set -eu

main() {
  from=${RUVREL_FROM:-https://github.com/ruvrel/ruvrel/releases/latest/download}

  case $(uname -m) in
    x86_64|amd64) cpu=x64 ;;
    aarch64|arm64) cpu=arm64 ;;
    *) stop "there is no file for this processor: $(uname -m)" ;;
  esac
  case $(uname -s) in
    Linux)
      system=linux
      if [ -n "${TERMUX_VERSION:-}" ] || [ "$(uname -o 2>/dev/null)" = Android ]; then system=android; fi ;;
    Darwin) system=macos ;;
    *) stop "there is no file for this system: $(uname -s)" ;;
  esac
  [ "$system-$cpu" != android-x64 ] || stop "there is no file for Android on this processor"
  file=ruvrel-$system-$cpu

  if command -v curl >/dev/null 2>&1; then get() { curl -fsSL -o "$2" "$1"; }
  elif command -v wget >/dev/null 2>&1; then get() { wget -q -O "$2" "$1"; }
  else stop "curl or wget is needed"; fi
  if command -v sha256sum >/dev/null 2>&1; then sum() { sha256sum "$1"; }
  elif command -v shasum >/dev/null 2>&1; then sum() { shasum -a 256 "$1"; }
  else stop "sha256sum or shasum is needed"; fi

  box=$(mktemp -d) || stop "cannot make a temporary folder"
  trap 'rm -rf "$box"' EXIT
  trap 'exit 1' INT TERM HUP
  echo "Downloading $file"
  get "$from/$file" "$box/ruvrel" || stop "the download did not work"
  get "$from/SHA256SUMS.txt" "$box/sums" || stop "the download did not work"
  want=
  while read -r one name; do
    if [ "$name" = "$file" ]; then want=$one; fi
  done < "$box/sums"
  have=$(sum "$box/ruvrel")
  have=${have%% *}
  [ "${#want}" = 64 ] && [ "$want" = "$have" ] || stop "the file is not the published one (SHA-256)"
  chmod 755 "$box/ruvrel"

  as=
  if [ -n "${RUVREL_DIR:-}" ]; then dir=$RUVREL_DIR
  elif [ "$system" = android ]; then dir=$PREFIX/bin
  else
    dir=/usr/local/bin
    if [ "$(id -u)" != 0 ] && ! { [ -d "$dir" ] && [ -w "$dir" ]; }; then
      if command -v sudo >/dev/null 2>&1; then
        echo "Your system password may be asked, to write in $dir"
        as=sudo
      else dir=$HOME/.local/bin; fi
    fi
  fi
  $as mkdir -p "$dir" || stop "cannot make $dir"
  # Copied beside, then renamed: also right while an older ruvrel is running.
  $as cp "$box/ruvrel" "$dir/.ruvrel-new" && $as chmod 755 "$dir/.ruvrel-new" && $as mv -f "$dir/.ruvrel-new" "$dir/ruvrel" ||
    stop "cannot write in $dir"
  "$dir/ruvrel" version || stop "ruvrel does not start here"
  echo "Installed in $dir"
  case ":$PATH:" in
    *":$dir:"*) echo "Start with: ruvrel help" ;;
    *) echo "This folder is not in your PATH. Add it: export PATH=\"$dir:\$PATH\"" ;;
  esac
}

stop() { echo "ruvrel was not installed: $1." >&2; exit 1; }

main "$@"
