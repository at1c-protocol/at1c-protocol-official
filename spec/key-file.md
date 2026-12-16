# AT1C Locked Key File: format 1 (DRAFT)

**Status:** Draft, 15 December 2026; resting added 16 December 2026. Built in `packages/sdk/src/keyFile.ts`. Companion to `keys.md`. **[standard]** marks an established pattern; **[AT1C choice]** marks a judgment call specific to this project. Not externally reviewed.

## 0. In plain words

- Your key sits in a file that is locked with a **long phrase** of six words, picked by the computer.
- You type the phrase once, when the program starts. After that, each approval needs only your **6-digit code**.
- Someone who copies the file gets nothing useful without the phrase. They cannot even start guessing the code, because the code is locked inside too.
- Left unused for five minutes, it rests. Your code wakes it.
- Three wrong codes in a row lock it, and then you need the long phrase again.

## 1. The file

```json
{
  "file": "AT1C/key-file/v1",
  "kdf": { "name": "scrypt", "n": 131072, "r": 8, "p": 1, "salt": "<32 bytes, base64url>" },
  "cipher": "AES-256-GCM",
  "nonce": "<12 bytes, base64url>",
  "box": "<1024 bytes of locked contents and a 16-byte tag, base64url>"
}
```

1. **Phrase to key.** Unicode NFKC, lower case, words separated by one space, UTF-8, then scrypt with the settings shown, giving 32 bytes. [standard]
2. **Locking.** AES-256-GCM. The additional data is the RFC 8785 (JCS) form of the file without `box`, so no field can be changed unnoticed. [standard]
3. **Fixed settings.** Format 1 allows only the settings shown. Anything else is refused before any work is done, so a swapped file cannot weaken the lock or exhaust memory. [AT1C choice]
4. **Fixed size.** The contents are padded to 1024 bytes. The file does not show whose key it is, or whether a duress code is set. [AT1C choice]

**Locked contents** (JCS): `authority`, `ml_dsa_65_seed` (32 bytes, base64url), `normal_code`, `duress_code` (or `null`), `pad`.

## 2. On disk

Mode 0600, never overwritten. A file that other users can read is refused.

## 3. The long phrase

Six words picked at random from 7,772 (the EFF large list without its four hyphenated words), about 77 bits. The computer picks them; people are not asked to invent one.

## 4. The short code

- Six digits. Runs and repeats (`123456`, `000000`) are turned down.
- An opened key is in one of three states:

| State | What it can do | How to move on |
|---|---|---|
| `open` | Each approval needs a code | Five minutes unused: `resting` |
| `resting` | Nothing. It signs nothing and takes no approvals | A right code: `open` |
| `locked` | Nothing. The key has been wiped from here | Open the file again with the long phrase |

- Three wrong codes in a row lock the key. The count carries on through resting and waking. A right code starts it again.
- **Waking approves nothing.** A code typed to wake the key is never taken as a yes; the next approval needs its own code. [AT1C choice]
- Both a wall clock and a steady clock are used, so the key also rests if the laptop slept or its clock was turned back. Only the human's actions restart the five minutes.
- A program should lock the key when it closes.

## 5. The duress code

The format has room for it: it must differ from the normal code in at least three places, and both are always compared. **Programs must not offer it to people until sealed notes (`identity-log.md` section 12) can be delivered.** A duress code that alerts nobody is worse than none.

## 6. Limits

1. A program running as the same user can read the phrase as it is typed, or the key from memory while the file is open. Run agents as a separate user (`gate.md` section 7).
2. **A resting key is still in memory.** Resting stops someone who sits down at your computer. It does not stop someone who can read the computer's memory, also while it sleeps. This is the price of not asking for the phrase every five minutes. To remove the key from memory, close the program.
3. Memory is overwritten on locking as far as the language allows. Closing the program is safer than locking it.
4. A forgotten phrase cannot be recovered. Recovery is the identity log's job: paper spare, other devices, trusted people.
5. "Wrong phrase" and "damaged file" give the same answer, because they cannot be told apart.

## 7. Test vector

`test-vectors/key-file-v1.json` (throwaway values), checked independently by `tools/check_key_file.py`.
