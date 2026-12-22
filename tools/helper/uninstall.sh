#!/bin/bash
# Removes the AT1C helper and its PRACTICE key. Run:  sudo bash tools/helper/uninstall.sh
set -u
[ "$(id -u)" = 0 ] || { echo "STOP: run it with sudo." >&2; exit 1; }
# Never delete anything that is not a practice key.
if [ -d /var/lib/at1c ] && [ -n "$(find /var/lib/at1c -mindepth 1 ! -name practice-key.json ! -path '/var/lib/at1c/chip' ! -path '/var/lib/at1c/chip/*' -print -quit)" ]; then
  echo "STOP: the helper holds a real key (or something other than a practice key). Nothing was removed." >&2; exit 1
fi
systemctl disable --now at1c-helper.socket 2>/dev/null
systemctl stop at1c-helper.service 2>/dev/null
rm -f /etc/systemd/system/at1c-helper.socket /etc/systemd/system/at1c-helper.service
systemctl daemon-reload
rm -f /usr/share/applications/at1c.desktop /usr/share/icons/hicolor/scalable/apps/at1c.svg
rm -rf /usr/lib/at1c /var/lib/at1c /srv/at1c/box /srv/at1c/answers
if id at1c >/dev/null 2>&1; then userdel at1c; fi
echo "HELPER REMOVED, with its practice key."
