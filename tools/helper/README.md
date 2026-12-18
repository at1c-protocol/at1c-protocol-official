# AT1C helper, step 2 (PRACTICE ONLY, Linux with systemd)

The helper ("the clerk") holds the human's key in its own system account, so agents and other programs cannot read it.

**Today it can:** make a practice key and keep it locked; open it with the six words; take a request an agent drops
in the deposit box; show it to the human in its own words; sign a practice receipt when the human types the code
(or a signed "no", which needs no code). A pretend agent then lets a practice gate check the receipt.
**Today it cannot:** use the security chip, show a window, or hold a real key.

```
sudo bash tools/helper/install.sh                      install it (build the SDK first)
bash tools/helper/check.sh                             check who can reach it
(cd / && sudo -u agent node /usr/lib/at1c/agent-practice.cjs)   a pretend agent asks
node /usr/lib/at1c/practice.cjs                        you answer, in another terminal
sudo bash tools/helper/uninstall.sh                    take it all away, with the practice key
```

What it adds: a system user `at1c`; folders `/usr/lib/at1c`, `/var/lib/at1c`, `/srv/at1c/box` (anyone may drop a
file in, only the clerk may look inside) and `/srv/at1c/answers` (an answer can be read by its known name; the folder
cannot be listed); two systemd files.

**Who can reach the clerk.** Only the user who installed it (and the administrator), through the permissions on
`/run/at1c/human.sock`. The agent is named by the system's record of who owns the file it dropped, not by anything
it writes.

**What is signed.** The receipt's `display_digest` is the fingerprint of the exact text the clerk shows under
"Exactly what will be signed". The one-line summary above it is worked out from the same payload, by the clerk.

**Limits.**
1. A program running as the human can also reach the clerk. It cannot get the key, but it could watch the code
   being typed, or answer in the human's place. Run agents as a separate user.
2. Restarting the computer empties the clerk's memory, and the six words are needed again. The chip will change that.
3. The practice gate takes the public key from the clerk's own answers folder. A real gate pins its key itself.
4. The clerk knows one kind of request (heating oil). Anything else in the box is thrown away unread.
5. Not reviewed by an outside expert. Do not use it for a real key.
