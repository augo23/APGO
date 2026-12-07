#!/usr/bin/env bash
#
# Fast inner loop for testing on redroid / an emulator: build a debug APK for
# x86_64 only, install it on the connected device and start it.
#
#   ./dev-apk.sh       # after every change; sets up what is missing by itself
#
# Faster than build-apk.sh because it:
#   * builds the Go core for x86_64 only (redroid is x86_64), not all 4 ABIs;
#   * skips the Go core entirely when nothing under ios/core changed;
#   * skips setup steps that are already satisfied (sdkmanager, gomobile init,
#     go mod tidy) instead of re-running them every time;
#   * keeps Gradle's daemon and build cache warm between runs.
# The APK it makes runs on x86_64 devices only. Releases use build-apk.sh.
#
# Environment:
#   APGO_FLAVOR=play|fdroid   which flavor to build (default play)
#   APGO_NO_LAUNCH=1          install only, do not start the app
set -euo pipefail
APGO_FLAVOR="${APGO_FLAVOR:-play}"
case "$APGO_FLAVOR" in play|fdroid) ;; *) echo "APGO_FLAVOR must be play or fdroid" >&2; exit 1 ;; esac
APGO_FLAVOR_CAP="$(printf %s "${APGO_FLAVOR:0:1}" | tr a-z A-Z)${APGO_FLAVOR:1}"

say() { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

ANDROID_DIR="$(cd "$(dirname "$0")" && pwd)"
CORE_DIR="$(cd "$ANDROID_DIR/../ios/core" && pwd)"
AAR="$ANDROID_DIR/app/libs/overlaymobile.aar"
APK="$ANDROID_DIR/app/build/outputs/apk/$APGO_FLAVOR/debug/app-$APGO_FLAVOR-debug.apk"
APP_ID="org.apgo.app"
NDK_VERSION="26.3.11579264"

: "${ANDROID_HOME:=${ANDROID_SDK_ROOT:-$HOME/Android/sdk}}"
export ANDROID_HOME ANDROID_SDK_ROOT="$ANDROID_HOME"
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/$NDK_VERSION"

# --- toolchain: find what is there, install only what is missing -------------
# In a Coder workspace only $HOME survives a restart: a Go installed with apt
# is gone afterwards, while ~/go (gomobile, Go's toolchain cache), the SDK and
# Gradle's caches remain. So look for Go wherever it may already be, and when
# it is nowhere, install it under $HOME, where it stays.
GO_WANT="$(sed -nE 's/^go ([0-9][0-9.]*).*/\1/p' "$CORE_DIR/go.mod")"
find_go() {
  command -v go 2>/dev/null && return 0
  local g
  for g in "$HOME/.local/go/bin/go" /usr/local/go/bin/go /usr/lib/go-*/bin/go \
           "$HOME"/go/pkg/mod/golang.org/toolchain@*-go"$GO_WANT".*/bin/go; do
    [ -x "$g" ] && { echo "$g"; return 0; }
  done
  return 1
}
install_go() {
  local os arch url tmp
  os="$(uname -s | tr A-Z a-z)"
  case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;;
    *) die "no Go download for $(uname -m): install Go $GO_WANT yourself" ;; esac
  url="https://go.dev/dl/go$GO_WANT.$os-$arch.tar.gz"
  say "Installing Go $GO_WANT into ~/.local/go (kept across workspace restarts)…"
  tmp="$(mktemp -d)"
  curl -fsSL "$url" -o "$tmp/go.tgz" || die "could not download $url"
  rm -rf "$HOME/.local/go"; mkdir -p "$HOME/.local"
  tar -C "$HOME/.local" -xzf "$tmp/go.tgz"
  rm -rf "$tmp"
}

GO="$(find_go)" || { install_go; GO="$HOME/.local/go/bin/go"; }
export PATH="$(dirname "$GO"):$PATH"
export PATH="$(go env GOPATH)/bin:$PATH"

# JDK 17+, the SDK manager or the NDK missing means a machine that was never
# set up: build-apk.sh knows how to install all of that (apt/Homebrew,
# licenses), so run it once, then carry on with the fast path below.
javac_major() { javac -version 2>&1 | sed -nE 's/^javac (1\.)?([0-9]+).*/\2/p'; }
SDKMGR="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
if ! command -v javac >/dev/null 2>&1 || [ "$(javac_major)" -lt 17 ] 2>/dev/null \
   || { [ ! -x "$SDKMGR" ] && [ ! -d "$ANDROID_NDK_HOME" ]; }; then
  say "First-time setup: running build-apk.sh once (this takes a while)…"
  bash "$ANDROID_DIR/build-apk.sh"
fi

# SDK packages Gradle and gomobile need; sdkmanager only for what is missing.
need=()
[ -d "$ANDROID_HOME/platforms/android-34" ]       || need+=("platforms;android-34")
[ -d "$ANDROID_HOME/build-tools/34.0.0" ]         || need+=("build-tools;34.0.0")
[ -d "$ANDROID_NDK_HOME" ]                        || need+=("ndk;$NDK_VERSION")
if [ ${#need[@]} -gt 0 ]; then
  [ -x "$SDKMGR" ] || die "missing ${need[*]} and no sdkmanager at $SDKMGR"
  say "Installing SDK packages: ${need[*]}…"
  yes | "$SDKMGR" --sdk_root="$ANDROID_HOME" --licenses >/dev/null || true
  "$SDKMGR" --sdk_root="$ANDROID_HOME" "${need[@]}" >/dev/null
fi

# gomobile + gobind at the x/mobile version ios/core/go.mod pins, so they match.
if ! command -v gomobile >/dev/null 2>&1 || ! command -v gobind >/dev/null 2>&1; then
  mobile_v="$(cd "$CORE_DIR" && go list -m -f '{{.Version}}' golang.org/x/mobile 2>/dev/null || echo latest)"
  say "Installing gomobile + gobind ($mobile_v)…"
  (cd "$CORE_DIR" && go install "golang.org/x/mobile/cmd/gomobile@$mobile_v" \
                                "golang.org/x/mobile/cmd/gobind@$mobile_v")
fi

# --- Go core: only when it changed -------------------------------------------
changed="$( [ -f "$AAR" ] && find "$CORE_DIR" \( -name '*.go' -o -name go.mod -o -name go.sum \) \
            -newer "$AAR" -print -quit )" || true
if [ ! -f "$AAR" ] || [ -n "$changed" ]; then
  say "Building the Go core for x86_64${changed:+ ($(basename "$changed") changed)}…"
  mkdir -p "$(dirname "$AAR")"
  cd "$CORE_DIR"
  grep -q 'golang.org/x/mobile' go.mod || go get -tool golang.org/x/mobile/cmd/gobind
  gomobile bind -target=android/amd64 -androidapi 24 -javapkg=org.apgo -o "$AAR" .
else
  say "Go core unchanged: reusing app/libs/overlaymobile.aar"
fi

# --- APK -----------------------------------------------------------------------
say "Assembling the debug APK…"
cd "$ANDROID_DIR"
echo "sdk.dir=$ANDROID_HOME" > local.properties
./gradlew --build-cache -PapgoVersion="${APGO_VERSION:-1.0.0}" :app:assemble${APGO_FLAVOR_CAP}Debug

# --- install on redroid ------------------------------------------------------------
# Whatever adb is first on PATH, so an existing connection to redroid is kept
# (a different adb version would restart the adb server). The workspace sets
# ANDROID_SERIAL to redroid's host:port; reconnect if the connection dropped.
command -v adb >/dev/null 2>&1 || PATH="$ANDROID_HOME/platform-tools:$PATH"
if ! adb get-state >/dev/null 2>&1 && [[ "${ANDROID_SERIAL:-}" == *:* ]]; then
  say "Connecting to $ANDROID_SERIAL…"
  adb connect "$ANDROID_SERIAL" >/dev/null 2>&1 || true
  timeout 15 adb -s "$ANDROID_SERIAL" wait-for-device >/dev/null 2>&1 || true
fi
if adb get-state >/dev/null 2>&1; then
  say "Installing on $(adb get-serialno)…"
  adb install -r -d "$APK" \
    || die "install failed. If it says INSTALL_FAILED_UPDATE_INCOMPATIBLE, a differently signed build is installed: adb uninstall $APP_ID (wipes its data), then rerun"
  if [ -z "${APGO_NO_LAUNCH:-}" ]; then
    say "Starting $APP_ID…"
    adb shell am force-stop "$APP_ID" >/dev/null 2>&1 || true
    adb shell monkey -p "$APP_ID" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 \
      || echo "could not start it automatically; open it on the device"
  fi
else
  say "No device connected; APK is at $APK"
fi
