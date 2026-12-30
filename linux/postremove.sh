#!/bin/sh
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi
# "apt purge" also deletes what the client kept outside the users' folders.
if [ "$1" = purge ]; then
	rm -rf /var/lib/apgo /var/log/apgo
fi
exit 0
