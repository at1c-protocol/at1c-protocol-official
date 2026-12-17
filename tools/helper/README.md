# AT1C helper, step 1 (PRACTICE ONLY, Linux with systemd)

The helper holds the human's key in its own system account, so agents and other programs cannot read it.

**Today it can:** make a practice key, keep it locked, open it with the six words, and check the 6-digit code.
**Today it cannot:** sign anything, take requests from agents, use the security chip, or show a window. Those are the next steps.

```
sudo bash tools/helper/install.sh      install it (build the SDK first)
bash tools/helper/check.sh             check who can reach it
node /usr/lib/at1c/practice.cjs        try it
sudo bash tools/helper/uninstall.sh    take it all away, with the practice key
```

What it adds to the computer: a system user `at1c`, the folders `/usr/lib/at1c` and `/var/lib/at1c`, and two systemd files, `at1c-helper.socket` and `at1c-helper.service`.

**Who can reach it.** Only the user who installed it (and the administrator). The system enforces this through the permissions on `/run/at1c/human.sock`, not our code.

**Limits.**
1. A program running as the human can also reach the helper. It cannot get the key, but it could watch the words or the code being typed. Run agents as a separate user.
2. Restarting the computer empties the helper's memory, and the six words are needed again. The security chip will change that.
3. The helper keeps an opened key in memory while it rests.
4. Not reviewed by an outside expert. Do not use it for a real key.
