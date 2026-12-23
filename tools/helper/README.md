# AT1C helper (Linux with systemd)

The helper holds the human's approver key in its own system account, so agents and other programs
cannot read it. It signs only after the human types their 6-digit code.

**It can:** hold a real key and extra keys with it (for example the registry key that signs agent certificates,
through `register-agent.js`, and an SLH-DSA partner key), or a practice key, locked with six words and a 6-digit code; sign repository merges for
the gate (`tools/gate-merge.mjs`); take practice requests from a deposit box that agents can drop into but not see
inside, and sign a practice receipt or a signed "no".
With the computer's security chip set up (`use-chip.cjs`), a restart needs only the 6-digit code; the six words
are for emergencies.

**The window** (`window.cjs`, opened by the AT1C icon) shows each request and takes your yes or no. It is a separate
program, so the part that speaks to a browser never holds a key: the helper itself has no network at all. If the window
is open when the gate asks for a merge, you answer there; if not, in the terminal as before.

```
sudo bash tools/helper/install.sh                          install, or update in place (keeps the key)
bash tools/helper/check.sh                                 check who can reach it
node /usr/lib/at1c/import-key.cjs <key file>               move a real key in; run again to add more keys
                                                           (a registry key, a partner key) under the same words and code
node tools/gate-merge.mjs use-helper                       one time: the gate signs through the helper
node /usr/lib/at1c/use-chip.cjs                            one time: after a restart, the code alone opens the key
node /usr/lib/at1c/window.cjs                              open the window (the AT1C icon does this)
node /usr/lib/at1c/open-key.cjs                            open the key, for example after a restart
(cd / && sudo -u agent node /usr/lib/at1c/agent-practice.cjs)   a pretend agent asks (practice key only)
node /usr/lib/at1c/practice.cjs                            answer practice requests
sudo bash tools/helper/uninstall.sh                        take it away (refuses while a real key is inside)
```

What it adds: a system user `at1c`; folders `/usr/lib/at1c`, `/var/lib/at1c` (the locked key), `/srv/at1c/box`
and `/srv/at1c/answers`; three systemd files; the AT1C icon; a
system user `at1c-room` for the quiet room.

**Who can reach the helper.** Only the user who installed it (and the administrator), through the permissions on
`/run/at1c/human.sock`.

**The quiet room** (`quiet.cjs`) is a plain text screen outside your desktop, on Ctrl + Alt + F9. Once you have set it
up there, a yes to a *big* decision is taken from nowhere else: changes to the helper, the gate or the signing code
(the list is `big.cjs`), and every new agent certificate. A no is taken from anywhere. The room shows its **room sign**,
three words you will see nowhere else. If the sign is missing or different, do not type your code. If the room cannot
open, big decisions wait.
If the room itself breaks, repair the code in your own copy and run `install.sh` again: that needs your computer
password, not the gate.

**Who can reach the window.** It listens on this computer only, on a new address each time, and only while it is open.
The page needs a one-time pass from a file only you can read. It uses a new, empty browser profile (no add-ons),
deleted when you close it. Never type your code in an AT1C page you did not open from the icon. The six words are never
typed in the window.

**What is signed.** The receipt's `display_digest` is the fingerprint of the exact text the helper wrote and the
human was shown.

**Backups.** The locked key file in `/var/lib/at1c` opens only with its six words. Keep your own locked backup of
the key as well: if the computer is lost, the backup is the way back.

**Limits.**
1. A program running as the human can also reach the helper. It cannot take the key, but it could watch the code
   being typed, or show the human a false request. Run agents as a separate user.
   The quiet room keeps big decisions out of its reach, but not if it catches your computer password: with that it
   could change the helper itself. A room sign only helps if you look for it.
2. Restarting the computer empties the helper's memory. With the chip set up, the code opens it again; the chip
   counts wrong tries itself. Each opening costs one try on the chip's count, which it forgets over time. Without
   the chip, the six words are needed.
3. The practice deposit box works with a practice key only, for now.
4. The window does not send duress notes yet, so do not rely on a duress code.
5. Not reviewed by an outside expert yet.
