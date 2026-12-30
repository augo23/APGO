#!/bin/sh
# Installs the APGO desktop app on a Linux without .deb or .rpm packages, such as
# Arch, Void, Gentoo or Alpine. Run it as root in the unpacked folder:
#
#   sudo ./install.sh              install, or update
#   sudo ./install.sh --uninstall  remove (settings in ~/.apgo stay)
set -eu
cd "$(dirname "$0")"

files() { (cd files && find . -type f -o -type l) | sed 's/^\.//'; }

[ "$(id -u)" = 0 ] || { echo "Run it as root: sudo $0 $*" >&2; exit 1; }

case "${1:-}" in
--uninstall)
	sh ./preremove.sh remove
	files | while read -r f; do rm -f "$f"; done
	rmdir /usr/libexec/apgo 2>/dev/null || true
	sh ./postremove.sh remove
	echo "APGO is removed. Left behind: /var/lib/apgo, /var/log/apgo and each user's ~/.apgo."
	exit 0
	;;
"") ;;
*) sed -n '2,7p' "$0"; exit 2 ;;
esac

for tool in pkexec xdg-open ip iptables; do
	command -v "$tool" >/dev/null 2>&1 || missing="${missing:-} $tool"
done
[ -z "${missing:-}" ] || echo "Not found:$missing. APGO needs them; install polkit, xdg-utils, iproute2 and iptables."

files | while read -r f; do
	mkdir -p "$(dirname "$f")"
	# A new file in its place, so that a program that runs is not written to.
	rm -f "$f"
	cp -P "files$f" "$f"
	[ -L "$f" ] || chown 0:0 "$f"
done
chown 0:0 /usr/libexec/apgo
chmod 755 /usr/libexec/apgo
for t in "update-desktop-database -q" "gtk-update-icon-cache -qtf /usr/share/icons/hicolor"; do
	command -v "${t%% *}" >/dev/null 2>&1 && $t || true
done
sh ./postinstall.sh
echo "APGO is installed. Open it from the applications menu, or type: apgo"
