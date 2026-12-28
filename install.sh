#!/usr/bin/env bash
set -euo pipefail

REPO="me3i/riftlock"
INSTALL_DIR="${RIFTLOCK_INSTALL_DIR:-/usr/local/bin}"

# Colour and motion only when stdout is a terminal; piped logs stay plain.
if [[ -t 1 ]]; then
  TTY=1
  C_RED=$'\033[1;38;5;196m'; C_GREEN=$'\033[1;38;2;57;255;20m'; C_YELLOW=$'\033[1;33m'
  C_CYAN=$'\033[1;36m'; C_PINK=$'\033[1;38;2;255;105;180m'
  C_DIM=$'\033[2m'; C_RESET=$'\033[0m'
else
  TTY=0; C_RED=; C_GREEN=; C_YELLOW=; C_CYAN=; C_PINK=; C_DIM=; C_RESET=
fi

info() { printf '%s[+]%s %s\n' "$C_GREEN" "$C_RESET" "$1"; }
warn() { printf '%s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$1" >&2; }
fail() { printf '%s[-] Error:%s %s\n' "$C_RED" "$C_RESET" "$1" >&2; exit 1; }

have_cargo() { command -v cargo >/dev/null 2>&1; }
have_cc() { command -v cc >/dev/null 2>&1 || command -v gcc >/dev/null 2>&1 || command -v clang >/dev/null 2>&1; }

# Download helpers shared by the release, source, and rustup fetches.
download() { # download <url> <output>
  if command -v curl >/dev/null 2>&1; then
    curl -fL --proto '=https' --tlsv1.2 --retry 5 --connect-timeout 15 "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -q "$1" -O "$2"
  else
    fail "curl or wget is required to download files."
  fi
}

# One-shot wordmark with a neon Pac-Man + rocket sweep that settles into a divider.
banner() {
  [[ "$TTY" == 1 ]] || return 0
  local width=34 i j row pac rocket ghost
  printf '\n  %s█▀█ █ █▀▀ ▀█▀ █   █▀█ █▀▀ █▄▀%s\n' "$C_GREEN" "$C_RESET"
  printf '  %s█▀▄ █ █▀   █  █   █ █ █   █▀▄%s\n' "$C_GREEN" "$C_RESET"
  printf '  %s▀ ▀ ▀ ▀    ▀  ▀▀▀ ▀▀▀ ▀▀▀ ▀ ▀%s  by me3i\n' "$C_GREEN" "$C_RESET"
  printf '  %sfind the gap · prove the exposure%s\n' "$C_DIM" "$C_RESET"
  for ((i = 0; i < width; i++)); do
    row=
    if ((i % 2 == 0)); then pac='C'; rocket='~=>*'; ghost='m'; else pac='o'; rocket='-=>>'; ghost='w'; fi
    for ((j = 0; j < width; j++)); do
      if ((j == i)); then
        row+="${C_YELLOW}${pac}${C_RESET}"
      elif ((j == i + 4)); then
        row+="${C_PINK}${ghost}${C_RESET}"
      elif ((j >= i - 4 && j < i)); then
        local ridx=$((j - (i - 4)))
        row+="${C_CYAN}${rocket:$ridx:1}${C_RESET}"
      elif ((j < i - 4)); then
        row+="${C_GREEN}█${C_RESET}"
      else
        row+="${C_DIM}·${C_RESET}"
      fi
    done
    printf '\r  ▕%s▏' "$row"
    sleep 0.025
  done
  printf '\r  %s' "$C_GREEN"
  for ((j = 0; j < width + 2; j++)); do printf '─'; done
  printf '%s\n\n' "$C_RESET"
}

# One line, redrawn in place: neon bar + Pac-Man & rocket animation + percent + MB.
bar_line() { # <bytes-done> <bytes-total; 0 = unknown>
  local done=$1 total=$2 width=32 fill=0 pct=0 i line= tick=${ANIM_TICK:-0}
  if ((total > 0)); then
    pct=$((done * 100 / total)); ((pct > 100)) && pct=100
    fill=$((pct * width / 100))
  fi
  ANIM_TICK=$((tick + 1))

  local pac='C' rocket='~=>*' ghost='m' gcol="$C_CYAN"
  (( (tick / 2) % 2 == 1 )) && { pac='o'; rocket='-=>>'; }
  (( (tick / 3) % 2 == 1 )) && ghost='w'
  (( (tick / 6) % 2 == 1 )) && gcol="$C_PINK"

  local rem=$((width - fill))
  local pac_pos=-1
  if ((rem > 0)); then
    pac_pos=$((fill + (tick % rem)))
  fi

  for ((i = 0; i < width; i++)); do
    if ((i < fill)); then
      line+="${C_GREEN}█${C_RESET}"
    elif ((pac_pos >= 0 && i == pac_pos)); then
      line+="${C_YELLOW}${pac}${C_RESET}"
    elif ((pac_pos >= 0 && i == pac_pos + 4 && i < width)); then
      line+="${gcol}${ghost}${C_RESET}"
    elif ((pac_pos >= 0 && i >= pac_pos - 4 && i < pac_pos && i >= fill)); then
      local ridx=$((i - (pac_pos - 4)))
      line+="${C_CYAN}${rocket:$ridx:1}${C_RESET}"
    else
      line+="${C_DIM}·${C_RESET}"
    fi
  done

  if ((total > 0)); then
    printf '\r  ▕%s▏ %3d%%  %s%d.%d / %d.%d MB%s\033[K' \
      "$line" "$pct" "$C_DIM" \
      $((done / 1048576)) $((done % 1048576 * 10 / 1048576)) \
      $((total / 1048576)) $((total % 1048576 * 10 / 1048576)) "$C_RESET"
  else
    local spin=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
    local spin_i=$((tick % ${#spin[@]}))
    printf '\r  %s%s%s ▕%s▏ %s%d.%d MB%s\033[K' \
      "$C_GREEN" "${spin[$spin_i]}" "$C_RESET" "$line" "$C_DIM" \
      $((done / 1048576)) $((done % 1048576 * 10 / 1048576)) "$C_RESET"
  fi
}

# Background the transfer and poll the partial file, so the bar is ours.
download_with_progress() { # <url> <output>
  local url=$1 out=$2 total=0 rc=0 pid size
  total=$(curl -fsIL --proto '=https' --tlsv1.2 --max-time 20 "$url" 2>/dev/null \
    | tr -d '\r' | awk 'tolower($1) == "content-length:" { v = $2 } END { print v + 0 }')
  if command -v curl >/dev/null 2>&1; then
    curl -fL --proto '=https' --tlsv1.2 --retry 5 --connect-timeout 15 -s "$url" -o "$out" &
  else
    wget -q "$url" -O "$out" &
  fi
  pid=$!
  DL_PID=$pid
  if [[ "$TTY" == 1 ]]; then
    while kill -0 "$pid" 2>/dev/null; do
      size=$(stat -c%s "$out" 2>/dev/null || printf 0)
      [[ "$size" =~ ^[0-9]+$ ]] || size=0
      bar_line "$size" "$total"
      sleep 0.08
    done
    wait "$pid" && rc=0 || rc=$?
    size=$(stat -c%s "$out" 2>/dev/null || printf 0)
    ((rc == 0 && total > 0)) && bar_line "$total" "$total" || bar_line "$size" "$total"
    printf '\n'
  else
    wait "$pid" && rc=0 || rc=$?
  fi
  DL_PID=
  return "$rc"
}

install_rust() {
  info "Installing Rust and Cargo via rustup..."
  local installer="$WORK_DIR/rustup-init.sh"
  download https://sh.rustup.rs "$installer" \
    || fail "Could not download the rustup installer from https://sh.rustup.rs."
  sh "$installer" -y --profile minimal \
    || fail "Rust installation failed. See https://rustup.rs for manual setup."
  if [[ -f "$HOME/.cargo/env" ]]; then
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
  fi
  have_cargo || fail "Rust was installed but Cargo is not available on PATH. Open a new shell and rerun './install.sh'."
}

ensure_rust() {
  have_cargo && return 0

  case "${RIFTLOCK_INSTALL_RUST:-1}" in
    0|false|no)
      fail "Rust and Cargo are required to build from source. Install them from https://rustup.rs and rerun './install.sh', or rerun with RIFTLOCK_INSTALL_RUST=1. Prebuilt release binaries (no Rust needed) are available at https://github.com/${REPO}/releases."
      ;;
    1|true|yes|'') ;;
    *) fail "RIFTLOCK_INSTALL_RUST must be '1' or '0'." ;;
  esac

  install_rust
}

build_tools_hint() {
  if command -v apt-get >/dev/null 2>&1; then
    printf '    sudo apt-get update && sudo apt-get install -y build-essential pkg-config\n'
  elif command -v dnf >/dev/null 2>&1; then
    printf '    sudo dnf install -y gcc gcc-c++ make pkg-config\n'
  elif command -v pacman >/dev/null 2>&1; then
    printf '    sudo pacman -S --needed base-devel pkg-config\n'
  elif command -v zypper >/dev/null 2>&1; then
    printf '    sudo zypper install -y gcc gcc-c++ make pkg-config\n'
  elif command -v apk >/dev/null 2>&1; then
    printf '    sudo apk add build-base pkg-config\n'
  else
    printf '    Install a C compiler, make, and pkg-config with your package manager.\n'
  fi
}

ensure_cc() {
  have_cc && return 0
  printf '[-] Error: a C compiler is required to build Riftlock from source.\n' >&2
  printf '    Install the build tools for your distribution, then rerun the installer:\n' >&2
  build_tools_hint >&2
  exit 1
}

# When the installer is run outside a checkout, fetch the repository so the
# source fallback can still work from the curl one-liner.
fetch_source() {
  info "No source checkout found; fetching the Riftlock repository..."
  local src="$WORK_DIR/src"
  mkdir -p -- "$src"

  if command -v git >/dev/null 2>&1 && git clone --depth 1 "https://github.com/${REPO}.git" "$src" >/dev/null 2>&1; then
    SCRIPT_DIR="$src"
    return 0
  fi

  local tarball="$WORK_DIR/riftlock.tar.gz"
  if download "https://codeload.github.com/${REPO}/tar.gz/refs/heads/main" "$tarball" \
    && tar -xzf "$tarball" -C "$src" --strip-components=1; then
    SCRIPT_DIR="$src"
    return 0
  fi

  fail "Could not fetch the Riftlock source. Check your network connection, or clone https://github.com/${REPO}.git manually and run './install.sh' from the repository."
}

[[ "$(uname -s)" == Linux ]] || fail "Riftlock's release installer supports Linux only."

case "$(uname -m)" in
  x86_64|amd64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) fail "Unsupported architecture: $(uname -m). Supported: x86_64, aarch64." ;;
esac
TARGET="${ARCH}-unknown-linux-musl"
ASSET="riftlock-${TARGET}"

banner
info "Detecting architecture... Linux ${ARCH}"

SCRIPT_SOURCE="${BASH_SOURCE[0]:-}"
if [[ -n "$SCRIPT_SOURCE" && -f "$SCRIPT_SOURCE" ]]; then
  SCRIPT_DIR="$(cd -- "$(dirname -- "$SCRIPT_SOURCE")" && pwd)"
else
  SCRIPT_DIR="$PWD"
fi

WORK_DIR="$(mktemp -d)"
DL_PID=""
trap '[[ -n "$DL_PID" ]] && kill "$DL_PID" 2>/dev/null; rm -rf -- "$WORK_DIR"' EXIT
BINARY="$WORK_DIR/$ASSET"
CHECKSUM_FILE=""

if [[ -f "$SCRIPT_DIR/$ASSET" ]]; then
  info "Using offline bundle binary..."
  cp -- "$SCRIPT_DIR/$ASSET" "$BINARY"
  if [[ -f "$SCRIPT_DIR/checksums.txt" ]]; then
    CHECKSUM_FILE="$SCRIPT_DIR/checksums.txt"
  fi
else
  info "Fetching latest release..."
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
  DOWNLOAD_FAILED=0
  if command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1; then
    download_with_progress "$BASE_URL/$ASSET" "$BINARY" || DOWNLOAD_FAILED=1
  else
    fail "curl or wget is required to download a release."
  fi

  if [[ "$DOWNLOAD_FAILED" == 1 ]]; then
    rm -f -- "$BINARY"

    if [[ ! -f "$SCRIPT_DIR/Cargo.toml" ]]; then
      fetch_source
    fi

    ensure_cc
    ensure_rust

    info "No published release asset found; building from source with Cargo..."
    (cd -- "$SCRIPT_DIR" && cargo build --release -p riftlock-cli) \
      || fail "Source build failed. Run 'cargo build --release -p riftlock-cli' in the repository for details."
    SOURCE_BINARY="$SCRIPT_DIR/target/release/riftlock"
    [[ -s "$SOURCE_BINARY" ]] || fail "Source build completed but the Riftlock binary was not found."
    cp -- "$SOURCE_BINARY" "$BINARY"
  else
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL "$BASE_URL/checksums.txt" -o "$WORK_DIR/checksums.txt" || rm -f -- "$WORK_DIR/checksums.txt"
    else
      wget -q "$BASE_URL/checksums.txt" -O "$WORK_DIR/checksums.txt" || rm -f -- "$WORK_DIR/checksums.txt"
    fi
    if [[ -s "$WORK_DIR/checksums.txt" ]]; then
      CHECKSUM_FILE="$WORK_DIR/checksums.txt"
    else
      rm -f -- "$WORK_DIR/checksums.txt"
      warn "No release checksum file was available; the download could not be checksum-verified."
    fi
  fi
fi

[[ -s "$BINARY" ]] || fail "The downloaded/offline binary is missing or empty."

if [[ -n "$CHECKSUM_FILE" ]]; then
  info "Verifying SHA256 checksum..."
  EXPECTED="$(awk -v file="$ASSET" '$2 == file { print $1; count++ } END { if (count != 1) exit 1 }' "$CHECKSUM_FILE")" \
    || fail "checksums.txt must contain exactly one entry for $ASSET."
  [[ "$EXPECTED" =~ ^[[:xdigit:]]{64}$ ]] || fail "Invalid SHA256 entry for $ASSET."
  ACTUAL="$(sha256sum "$BINARY" | awk '{print $1}')"
  [[ "${ACTUAL,,}" == "${EXPECTED,,}" ]] || fail "SHA256 checksum mismatch for $ASSET."
  printf '    SHA256 verified: %.12s…\n' "$ACTUAL"
else
  warn "Proceeding without checksum verification."
fi

[[ -n "$INSTALL_DIR" ]] || fail "RIFTLOCK_INSTALL_DIR cannot be empty."
DEST="$INSTALL_DIR/riftlock"
if [[ -e "$DEST" ]]; then
  info "Updating existing install in ${INSTALL_DIR}..."
else
  info "Installing to ${INSTALL_DIR}..."
fi
if [[ -d "$INSTALL_DIR" && -w "$INSTALL_DIR" ]]; then
  install -D -m 0755 -- "$BINARY" "$DEST"
else
  command -v sudo >/dev/null 2>&1 || fail "Cannot write to $INSTALL_DIR and sudo is not installed. Set RIFTLOCK_INSTALL_DIR to a writable directory."
  { : >/dev/tty; } 2>/dev/null || fail "Administrator access is required, but no terminal is available for a secure sudo password prompt. Set RIFTLOCK_INSTALL_DIR to a writable directory."
  sudo -S -p '[sudo] Password: ' install -D -m 0755 -- "$BINARY" "$DEST" </dev/tty \
    || fail "Installation to $DEST failed."
fi

VERSION="$("$DEST" --version 2>/dev/null | awk 'NF { last = $NF } END { print last }')" || VERSION=
if [[ -n "$VERSION" ]]; then
  printf '%s[✓]%s Riftlock %s installed: %s\n' "$C_GREEN" "$C_RESET" "$VERSION" "$DEST"
else
  printf '%s[✓]%s Riftlock installed: %s\n' "$C_GREEN" "$C_RESET" "$DEST"
fi
case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*) ;;
  *) warn "$INSTALL_DIR is not in PATH. Add it to your shell profile to run 'riftlock' directly." ;;
esac
