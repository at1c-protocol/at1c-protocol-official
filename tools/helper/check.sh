#!/bin/bash
# Checks who can reach the AT1C helper. Run from your own user:  bash tools/helper/check.sh
# It uses sudo only to act as the "agent" user, who should be turned away everywhere.
set -u
[ "$(id -u)" != 0 ] || { echo "STOP: run it as yourself, without sudo." >&2; exit 1; }
[ -S /run/at1c/human.sock ] || { echo "STOP: the helper is not installed." >&2; exit 1; }
id agent >/dev/null 2>&1 || { echo "STOP: there is no agent user here." >&2; exit 1; }
sudo -v || exit 1
cd /
fails=0
say() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1 (got: $2)"; fails=$((fails + 1)); fi; }
knock='const c=require("net").connect("/run/at1c/human.sock");c.on("error",e=>{console.log(e.code);process.exit()});c.on("data",()=>{console.log("ANSWERED");process.exit()});c.write("{\"do\":\"status\"}\n")'
look() { "$@" ls /var/lib/at1c >/dev/null 2>&1 && echo OPEN || echo CLOSED; }

say "you can reach the helper" "$(node -e "$knock")" ANSWERED
say "the agent is turned away" "$(sudo -u agent node -e "$knock")" EACCES
say "the agent cannot look in the helper's folder" "$(look sudo -u agent)" CLOSED
say "you cannot look in it either, without sudo" "$(look env)" CLOSED
w=no; for f in /run/at1c /srv/at1c/answers /usr/lib/at1c /usr/lib/at1c/helper.cjs /usr/lib/at1c/window.cjs /usr/lib/at1c/window.html /usr/lib/at1c/quiet.cjs /usr/lib/at1c/big.cjs /etc/systemd/system/at1c-quiet.service /usr/share/applications/at1c.desktop /etc/systemd/system/at1c-helper.service; do
  if [ -w "$f" ] || sudo -u agent test -w "$f"; then w="$f"; fi
done
say "the agent cannot look inside the deposit box" "$(sudo -u agent ls /srv/at1c/box >/dev/null 2>&1 && echo OPEN || echo CLOSED)" CLOSED
say "the agent cannot list the answers" "$(sudo -u agent ls /srv/at1c/answers >/dev/null 2>&1 && echo OPEN || echo CLOSED)" CLOSED
if [ -e /dev/tpmrm0 ]; then say "the agent cannot use the security chip" "$(sudo -u agent test -r /dev/tpmrm0 && echo OPEN || echo CLOSED)" CLOSED; fi
say "neither of you can change the helper, the window or the icon" "$w" no
say "the helper runs as its own user" "$(ps -o user= -p "$(systemctl show -p MainPID --value at1c-helper.service)" | tr -d ' ')" at1c
for p in PrivateNetwork ProtectHome NoNewPrivileges; do say "the system reports $p is on" "$(systemctl show -p $p --value at1c-helper.service)" yes; done
if [ -e /dev/tty9 ]; then
  say "the quiet room is running, as its own user" "$(ps -o user= -p "$(systemctl show -p MainPID --value at1c-quiet.service)" 2>/dev/null | tr -d ' ')" at1c-room
  r=no; for f in /dev/tty9 /dev/vcs9 /dev/vcsa9 /dev/vcsu9 /run/at1c-quiet; do for u in env "sudo -u agent"; do
    if $u test -r "$f" || $u test -w "$f"; then r="$f"; fi
  done; done
  say "neither of you can read or write the quiet room's screen, or use its door" "$r" no
  say "the agent cannot press keys for you" "$(sudo -u agent test -w /dev/uinput && echo OPEN || echo CLOSED)" CLOSED
  [ ! -w /dev/uinput ] || echo "note  programs running as you can press keys for you (/dev/uinput). This weakens the quiet room. Show this to Claude."
fi
echo "failures $fails"
[ "$fails" = 0 ]
