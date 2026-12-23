#!/bin/bash
# Installs or updates the AT1C helper. Run from your own user:  sudo bash tools/helper/install.sh
# Adds: a system user "at1c", the folder /usr/lib/at1c, the deposit box, the quiet room
# (system user "at1c-room", on screen 9), three systemd files, and the AT1C icon.
# Running it again updates the program and keeps the key it holds (/var/lib/at1c is never touched).
# Take it all away again with:  sudo bash tools/helper/uninstall.sh (it refuses while a real key is inside).
set -eu
stop() { echo "STOP: $*" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
sdk=$(cd "$here/../../packages/sdk" && pwd)
human=${SUDO_USER:-}

[ "$(id -u)" = 0 ] || stop "run it with sudo."
[ -n "$human" ] && [ "$human" != root ] && [ "$human" != agent ] && [ "$human" != at1c ] || stop "run it with sudo from your own user, not as root or agent."
[[ $human =~ ^[a-z_][a-z0-9_-]*$ ]] || stop "that user name is not supported."
update=no
if [ -e /usr/lib/at1c/.installed-for ]; then
  [ "$(cat /usr/lib/at1c/.installed-for)" = "$human" ] || stop "it was installed for another user. Show this to Claude first."
  update=yes
else
  [ ! -e /usr/lib/at1c ] && [ ! -e /etc/systemd/system/at1c-helper.service ] || stop "an older copy is installed. Run uninstall.sh first."
  [ ! -e /srv/at1c/box ] && [ ! -e /srv/at1c/answers ] || stop "the deposit box already exists. Run uninstall.sh first."
  [ ! -e /var/lib/at1c ] || stop "/var/lib/at1c already exists. Show this to Claude first."
  ! id at1c >/dev/null 2>&1 || stop "a user called at1c already exists. Show this to Claude first."
fi

node=$(PATH=/usr/bin:/usr/local/bin command -v node) || stop "Node is not installed for the whole computer."
node=$(readlink -f "$node")
[ "$(stat -c %u "$node")" = 0 ] || stop "$node does not belong to the system."
[ -f "$sdk/dist/src/keyFile.js" ] && grep -q 'wake(code)' "$sdk/dist/src/keyFile.js" || stop "build the SDK first: cd packages/sdk && npm run build"
noble=$sdk/node_modules/@noble
[ -d "$noble/post-quantum" ] || noble=$here/../../node_modules/@noble
[ -d "$noble/post-quantum" ] || stop "could not find @noble/post-quantum. Run: cd packages/sdk && npm install"

[ "$update" = no ] || { systemctl stop at1c-helper.service at1c-helper.socket 2>/dev/null; rm -rf /usr/lib/at1c/sdk; }
install -d -m 755 /usr/lib/at1c /usr/lib/at1c/sdk /usr/lib/at1c/sdk/node_modules
install -m 644 "$here/helper.cjs" "$here/practice.cjs" "$here/agent-practice.cjs" "$here/client.cjs" "$here/import-key.cjs" "$here/chip.cjs" "$here/use-chip.cjs" "$here/open-key.cjs" "$here/window.cjs" "$here/window.html" "$here/big.cjs" "$here/quiet.cjs" /usr/lib/at1c/
echo "$human" > /usr/lib/at1c/.installed-for
cp -rL --no-preserve=all "$sdk/dist" /usr/lib/at1c/sdk/
cp -L --no-preserve=all "$sdk/package.json" /usr/lib/at1c/sdk/
cp -rL --no-preserve=all "$noble" /usr/lib/at1c/sdk/node_modules/
chmod -R u=rwX,go=rX /usr/lib/at1c

id at1c >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment "AT1C helper" at1c
id at1c-room >/dev/null 2>&1 || useradd --system --gid at1c --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment "AT1C quiet room" at1c-room
# The deposit box: anyone may drop a file in, nobody but the helper may look inside (1733). Answers: a known name
# can be read, the folder cannot be listed (711).
[ -d /srv/at1c ] || install -d -m 755 /srv/at1c
[ -d /srv/at1c/box ] || install -d -o at1c -g at1c -m 1733 /srv/at1c/box
[ -d /srv/at1c/answers ] || install -d -o at1c -g at1c -m 711 /srv/at1c/answers
sed "s|@HUMAN@|$human|" "$here/at1c-helper.socket" > /etc/systemd/system/at1c-helper.socket
sed "s|@NODE@|$node|" "$here/at1c-helper.service" > /etc/systemd/system/at1c-helper.service
sed "s|@NODE@|$node|" "$here/at1c-quiet.service" > /etc/systemd/system/at1c-quiet.service
# The security chip: only if this computer has one, and the group that may use it.
if ! [ -e /dev/tpmrm0 ] || ! getent group tss >/dev/null; then
  sed -i '/^DeviceAllow=\/dev\/tpmrm0/d; /^SupplementaryGroups=tss/d' /etc/systemd/system/at1c-helper.service
  echo "No security chip found here: the six words will be needed after every restart."
fi
chmod 644 /etc/systemd/system/at1c-helper.socket /etc/systemd/system/at1c-helper.service /etc/systemd/system/at1c-quiet.service
if command -v restorecon >/dev/null; then restorecon -RF /usr/lib/at1c /srv/at1c/box /srv/at1c/answers /etc/systemd/system/at1c-helper.socket /etc/systemd/system/at1c-helper.service /etc/systemd/system/at1c-quiet.service; fi
# The icon that opens the window.
install -d -m 755 /usr/share/applications /usr/share/icons/hicolor/scalable/apps
sed "s|@NODE@|$node|" "$here/at1c.desktop" > /usr/share/applications/at1c.desktop
install -m 644 "$here/at1c.svg" /usr/share/icons/hicolor/scalable/apps/at1c.svg
chmod 644 /usr/share/applications/at1c.desktop
if command -v restorecon >/dev/null; then restorecon -F /usr/share/applications/at1c.desktop /usr/share/icons/hicolor/scalable/apps/at1c.svg; fi
if command -v gtk-update-icon-cache >/dev/null; then gtk-update-icon-cache -q /usr/share/icons/hicolor 2>/dev/null || true; fi
systemctl daemon-reload
systemctl enable --now at1c-helper.socket
if [ -e /dev/tty9 ]; then
  systemctl enable -q at1c-quiet.service
  systemctl restart at1c-quiet.service || echo "The quiet room did not start. Everything else works as before."
else echo "No screen 9 here, so there is no quiet room."; fi
echo
if [ "$update" = yes ]; then echo "HELPER UPDATED for $human. The key it holds was kept; open it with your 6-digit code if the security chip is set up, or with your six words."; else echo "HELPER INSTALLED for $human."; fi
