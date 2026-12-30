#!/bin/sh
# deb says "remove" or "upgrade", rpm the number of versions that stay.
case "$1" in upgrade | 1) exit 0 ;; esac
if [ -d /run/systemd/system ]; then
	systemctl disable --now apgo.service >/dev/null 2>&1 || true
fi
pkill -x APGO 2>/dev/null
exit 0
