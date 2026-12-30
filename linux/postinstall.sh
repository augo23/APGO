#!/bin/sh
# After installing or updating. A client that runs is restarted with the new version.
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
	systemctl try-restart apgo.service || true
fi
exit 0
