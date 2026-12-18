#!/bin/bash
# Installs the AT1C helper for PRACTICE. Run from your own user:  sudo bash tools/helper/install.sh
# Adds: a system user "at1c", the folder /usr/lib/at1c, and two systemd files. Touches no existing key.
# Take it all away again with:  sudo bash tools/helper/uninstall.sh
set -eu
stop() { echo "STOP: $*" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
sdk=$(cd "$here/../../packages/sdk" && pwd)
human=${SUDO_USER:-}

[ "$(id -u)" = 0 ] || stop "run it with sudo."
[ -n "$human" ] && [ "$human" != root ] && [ "$human" != agent ] && [ "$human" != at1c ] || stop "run it with sudo from your own user, not as root or agent."
[[ $human =~ ^[a-z_][a-z0-9_-]*$ ]] || stop "that user name is not supported."
[ ! -e /usr/lib/at1c ] && [ ! -e /etc/systemd/system/at1c-helper.service ] || stop "it is already installed. To start again, run uninstall.sh first."
[ ! -e /srv/at1c/box ] && [ ! -e /srv/at1c/answers ] || stop "the deposit box already exists. Run uninstall.sh first."
[ ! -e /var/lib/at1c ] || stop "/var/lib/at1c already exists. Show this to Claude first."
! id at1c >/dev/null 2>&1 || stop "a user called at1c already exists. Show this to Claude first."

node=$(PATH=/usr/bin:/usr/local/bin command -v node) || stop "Node is not installed for the whole computer."
node=$(readlink -f "$node")
[ "$(stat -c %u "$node")" = 0 ] || stop "$node does not belong to the system."
[ -f "$sdk/dist/src/keyFile.js" ] && grep -q 'wake(code)' "$sdk/dist/src/keyFile.js" || stop "build the SDK first: cd packages/sdk && npm run build"
noble=$sdk/node_modules/@noble
[ -d "$noble/post-quantum" ] || noble=$here/../../node_modules/@noble
[ -d "$noble/post-quantum" ] || stop "could not find @noble/post-quantum. Run: cd packages/sdk && npm install"

install -d -m 755 /usr/lib/at1c /usr/lib/at1c/sdk /usr/lib/at1c/sdk/node_modules
install -m 644 "$here/helper.cjs" "$here/practice.cjs" "$here/agent-practice.cjs" /usr/lib/at1c/
cp -rL --no-preserve=all "$sdk/dist" /usr/lib/at1c/sdk/
cp -L --no-preserve=all "$sdk/package.json" /usr/lib/at1c/sdk/
cp -rL --no-preserve=all "$noble" /usr/lib/at1c/sdk/node_modules/
chmod -R u=rwX,go=rX /usr/lib/at1c

useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment "AT1C helper" at1c
# The deposit box: anyone may drop a file in, nobody but the clerk may look inside (1733). Answers: a known name
# can be read, the folder cannot be listed (711).
[ -d /srv/at1c ] || install -d -m 755 /srv/at1c
install -d -o at1c -g at1c -m 1733 /srv/at1c/box
install -d -o at1c -g at1c -m 711 /srv/at1c/answers
sed "s|@HUMAN@|$human|" "$here/at1c-helper.socket" > /etc/systemd/system/at1c-helper.socket
sed "s|@NODE@|$node|" "$here/at1c-helper.service" > /etc/systemd/system/at1c-helper.service
chmod 644 /etc/systemd/system/at1c-helper.socket /etc/systemd/system/at1c-helper.service
if command -v restorecon >/dev/null; then restorecon -RF /usr/lib/at1c /srv/at1c/box /srv/at1c/answers /etc/systemd/system/at1c-helper.socket /etc/systemd/system/at1c-helper.service; fi
systemctl daemon-reload
systemctl enable --now at1c-helper.socket
echo
echo "HELPER INSTALLED for $human. Practice keys only."
