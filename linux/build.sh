#!/usr/bin/env bash
#
# Builds the APGO desktop app for Linux: a .deb, an .rpm and a .tar.gz for every
# architecture, without a Linux machine or a C compiler.
#
#   bash linux/build.sh [VERSION] [OUTPUT FOLDER]
#
# It needs Go. The packages are made by nfpm, which Go fetches and checks.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export VERSION="${1:-0.0.0}"
OUT="${2:-$ROOT/linux/dist}"
NFPM=github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.46.3 # later ones need a newer Go than the app
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

GOBIN="$WORK" go install "$NFPM"

tree() { # <GOARCH> <folder>: the files as they will be installed
	local t="$2" lib="$2/usr/libexec/apgo" size
	mkdir -p "$lib" "$t/usr/bin"
	(cd "$ROOT/desktop" && CGO_ENABLED=0 GOOS=linux GOARCH="$1" go build -trimpath -ldflags="-s -w" -o "$lib/APGO" .)
	(cd "$ROOT/client" && CGO_ENABLED=0 GOOS=linux GOARCH="$1" go build -trimpath -ldflags="-s -w" -o "$lib/overlay-client" .)
	ln -s ../libexec/apgo/APGO "$t/usr/bin/apgo"
	put() { mkdir -p "$t/$(dirname "$2")" && cp "$ROOT/$1" "$t/$2" && chmod 644 "$t/$2"; }
	put linux/org.apgo.desktop.desktop usr/share/applications/org.apgo.desktop.desktop
	put linux/org.apgo.desktop.metainfo.xml usr/share/metainfo/org.apgo.desktop.metainfo.xml
	put linux/org.apgo.desktop.policy usr/share/polkit-1/actions/org.apgo.desktop.policy
	put linux/apgo.service usr/lib/systemd/system/apgo.service
	put linux/apgo.logrotate etc/logrotate.d/apgo
	put LICENSE usr/share/licenses/apgo/LICENSE
	put desktop/webui/logo.svg usr/share/icons/hicolor/scalable/apps/org.apgo.desktop.svg
	for size in 16 32 128 256 512; do
		put "macos/AppIcon.iconset/icon_${size}x$size.png" "usr/share/icons/hicolor/${size}x$size/apps/org.apgo.desktop.png"
	done
}

package() { # <GOARCH> <the name rpm has for it>
	export ARCH="$1" TREE="$WORK/$1/files"
	tree "$ARCH" "$TREE"
	(cd "$ROOT/linux" && "$WORK/nfpm" package -p deb -t "$OUT/APGO-$VERSION-linux-$1.deb" &&
		"$WORK/nfpm" package -p rpm -t "$OUT/APGO-$VERSION-linux-$2.rpm") >/dev/null
	cp "$ROOT"/linux/{install,postinstall,preremove,postremove}.sh "$ROOT/linux/README.md" "$WORK/$1/"
	chmod 755 "$WORK/$1/install.sh"
	COPYFILE_DISABLE=1 tar --no-xattrs -czf "$OUT/APGO-$VERSION-linux-$2.tar.gz" -C "$WORK/$1" .
	for f in "$OUT/APGO-$VERSION-linux-$1.deb" "$OUT/APGO-$VERSION-linux-$2".{rpm,tar.gz}; do
		# nfpm makes an empty package without complaint.
		[[ $(wc -c <"$f") -gt 4000000 ]] || { echo "$f is too small" >&2; return 1; }
	done
	echo "built linux/$1"
}

package amd64 x86_64 & first=$!
package arm64 aarch64
wait $first
ls -lh "$OUT"/APGO-"$VERSION"-linux-*
