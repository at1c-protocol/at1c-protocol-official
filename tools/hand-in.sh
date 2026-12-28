#!/bin/bash
# One command for a change that arrives as a patch file. Run it from your own user, in your copy of the repository:
#   bash tools/hand-in.sh <name> <sha256 fingerprint>
# It takes ~/Downloads/<name>.patch and does the usual routine: checks the fingerprint, has the "agent" user commit it
# and hand it in, asks the gate, updates your copy, and offers to install the helper if the change touches it.
# It approves nothing. Only your 6-digit code at the gate does that, after you have read the request.
# The first line of the patch file says what the change is:  AT1C-Message: <one line>
set -euo pipefail
stop() { echo "STOP: $1" >&2; exit 1; }
step() { printf '\n== %s\n' "$1"; }

name=${1:-}; want=${2:-}
[ "$(id -u)" != 0 ] && [ "$(id -un)" != agent ] || stop "run it from your own user, not with sudo and not as agent."
[[ $name =~ ^[a-z0-9][a-z0-9-]{0,40}$ ]] || stop "usage: bash tools/hand-in.sh <name> <sha256 fingerprint>"
[[ $want =~ ^[0-9a-f]{64}$ ]] || stop "the fingerprint must be the whole 64 characters."
repo=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd); cd "$repo"

step "1. Check the file and your copy"
file="${AT1C_DOWNLOADS:-$HOME/Downloads}/$name.patch"
[ -f "$file" ] || stop "$file is not there. Download it first."
# Work from one private copy, so the file that was checked is the file that is handed in.
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
cp -- "$file" "$tmp/p"
got=$(sha256sum "$tmp/p" | cut -d' ' -f1)
[ "$got" = "$want" ] || stop "the fingerprint is different. This file: $got"
message=$(head -n 1 "$tmp/p")
[[ $message =~ ^AT1C-Message:\ [[:print:]]{5,120}$ ]] || stop "the patch file has no AT1C-Message line."
message=${message#AT1C-Message: }
[ "$(git symbolic-ref --short HEAD)" = main ] || stop "your copy is not on main."
git diff --quiet HEAD || stop "your copy has changes that are not committed."
git pull -q --ff-only || stop "could not update your copy from GitHub."
base=$(git rev-parse HEAD)
git apply --check "$tmp/p" || stop "the patch does not fit the latest main."
echo "Fingerprint ok. Change: $message"
git --no-pager apply --stat "$tmp/p"

step "2. The agent hands it in (your computer password, if asked)"
# The agent's own account does this, with none of your keys or logins. The patch goes in through a pipe.
cd / # the agent may not look in your folders, not even to start there
sudo -u agent -H bash -c '
  set -eu
  cd ~/work
  git fetch -q origin
  [ "$(git rev-parse origin/main)" = "$3" ] || { echo "the agent sees a different main" >&2; exit 1; }
  git checkout -q -f -B "$1" origin/main
  git clean -q -f -d
  git apply --index -
  git commit -q -m "$2"
  git push -q --force inbox "$1"
  git --no-pager log -1 --format="Handed in: %h %s"
' hand-in "$name" "$message" "$base" < "$tmp/p" || stop "the agent could not hand it in. Nothing was merged."

step "3. Your yes or no, at the gate"
cd "$repo"
node tools/gate-merge.mjs merge "$name" || stop "not merged."
git pull -q --ff-only || stop "merged, but your copy could not be updated. Run: git pull"
now=$(git rev-parse HEAD)
[ "$now" != "$base" ] || { echo "Nothing was merged."; exit 0; }
# What reached main must be this patch and one receipt, nothing else.
git diff --no-renames "$base" "$now" -- . ':!.at1c/receipts' | git patch-id --stable | cut -d' ' -f1 > "$tmp/a"
git patch-id --stable < "$tmp/p" | cut -d' ' -f1 > "$tmp/b"
cmp -s "$tmp/a" "$tmp/b" || stop "merged, but main is not the same as the patch. Show this to Claude."
echo "Your copy is up to date, and main holds exactly this change."

if ! git diff --quiet "$base" "$now" -- tools/helper packages/sdk/dist; then
  step "4. This change touches the helper"
  read -rp "Press Enter to install it now, or Ctrl+C to leave it for later: "
  sudo bash tools/helper/install.sh
  bash tools/helper/check.sh
fi
printf '\nALL DONE: %s is on main at %s\n' "$name" "$(git rev-parse --short HEAD)"
